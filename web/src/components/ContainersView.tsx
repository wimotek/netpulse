import React, { useEffect, useState, useCallback, useMemo, useRef } from 'react';
import {
  Box,
  Layers,
  HardDrive,
  Network,
  FileCode2,
  Store,
  RefreshCw,
  Play,
  Square,
  RotateCw,
  Pause,
  Trash2,
  Plus,
  Terminal as TerminalIcon,
  ScrollText,
  Info,
  Pin,
  Search,
  Download,
  FolderOpen,
  Copy,
  Check,
  X,
  Edit3,
  Eye,
  EyeOff,
  ArrowUpCircle,
  Settings,
  Database,
  Clock,
  AlertTriangle,
  Hammer,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import {
  ComposeTemplatesPanel,
  DockerSettingsPanel,
  RepositoriesPanel,
} from './DockerExtrasPanels';
import type {
  AppStoreTemplate,
  ComposeStackItem,
  ComposeTemplateItem,
  ContainerAutoUpdateConfig,
  ContainerAutoUpdateLiveState,
  ContainerAutoUpdateResult,
  ContainerPrefs,
  DetectedComposeStackItem,
  DockerContainerItem,
  DockerDaemonSettings,
  DockerExecRequest,
  DockerImageItem,
  DockerNetworkItem,
  DockerRepositoryItem,
  DockerVolumeItem,
  PanelNode,
} from '../types';
import { FloatingNotice } from './FloatingNotice';
import { HelpTip } from './HelpTip';
import { DirPickerModal } from './DirPickerModal';

type ContainerTab = 'containers' | 'compose' | 'images' | 'networks' | 'volumes' | 'repos' | 'templates' | 'settings';

const DEFAULT_DOCKER_SETTINGS: DockerDaemonSettings = {
  running: true,
  enabled: true,
  version: '29.1.3',
  registryMirrors: [],
  insecureRegistries: [],
  ipv6: false,
  logOptionEnabled: false,
  logDriver: 'json-file',
  logMaxSize: '100m',
  logMaxFile: '3',
  iptables: true,
  nvidiaGpuSupport: false,
  liveRestore: false,
  cgroupDriver: 'cgroupfs',
  unixSocket: 'unix:///var/run/docker.sock',
  dataRoot: '/var/lib/docker',
  storageDriver: 'overlay2',
  dns: [],
  defaultAddressPools: [],
};

const DEFAULT_AUTO_UPDATE_CONFIG: ContainerAutoUpdateConfig = {
  enabled: false,
  cronExpression: '0 4 * * *',
  onlyIfChanged: true,
  cleanupOld: false,
  lastResults: [],
};

const AUTO_UPDATE_CRON_PRESETS: Array<{ label: string; expr: string }> = [
  { label: '每天 04:00 (UTC)', expr: '0 4 * * *' },
  { label: '每 12 小时', expr: '0 */12 * * *' },
  { label: '每 6 小时', expr: '0 */6 * * *' },
  { label: '每小时', expr: '0 * * * *' },
  { label: '每周日 03:00', expr: '0 3 * * 0' },
];

function formatAutoUpdateTime(iso?: string): string {
  if (!iso) return '暂无';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', { hour12: false });
}

interface ContainersViewProps {
  nodeId: string;
  nodes: PanelNode[];
  onChangeNode: (id: string) => void;
  onOpenDockerTerminal: (req: DockerExecRequest) => void;
  onOpenPathInFiles: (dirPath: string) => void;
}

interface CreateFormState {
  name: string;
  image: string;
  restartPolicy: 'unless-stopped' | 'always' | 'on-failure' | 'no';
  network: string;
  portsText: string;
  volumesText: string;
  envsText: string;
  command: string;
}

const DEFAULT_CREATE_FORM: CreateFormState = {
  name: '',
  image: '',
  restartPolicy: 'unless-stopped',
  network: '',
  portsText: '',
  volumesText: '',
  envsText: '',
  command: '',
};

const QUICK_IMAGE_PRESETS: Array<{ label: string; image: string; name: string; ports: string; volumes: string; envs: string }> = [
  { label: 'Nginx Alpine', image: 'nginx:alpine', name: 'nginx-web', ports: '8080:80', volumes: '/opt/netpulse/data/nginx/html:/usr/share/nginx/html', envs: '' },
  { label: 'Redis 7', image: 'redis:7-alpine', name: 'redis-cache', ports: '127.0.0.1:6379:6379', volumes: '/opt/netpulse/data/redis:/data', envs: '' },
  { label: 'PostgreSQL 16', image: 'postgres:16-alpine', name: 'postgres-db', ports: '127.0.0.1:5432:5432', volumes: '/opt/netpulse/data/postgres:/var/lib/postgresql/data', envs: 'POSTGRES_PASSWORD=change_me_strong\nPOSTGRES_DB=app' },
  { label: 'Uptime Kuma', image: 'louislam/uptime-kuma:1', name: 'uptime-kuma', ports: '3001:3001', volumes: '/opt/netpulse/data/uptime-kuma:/app/data', envs: '' },
];

function formatNetworks(n?: string[] | string): string {
  if (!n) return '-';
  if (Array.isArray(n)) return n.length > 0 ? n.join(', ') : '-';
  return n || '-';
}

export const ContainersView: React.FC<ContainersViewProps> = ({
  nodeId,
  nodes,
  onChangeNode,
  onOpenDockerTerminal,
  onOpenPathInFiles,
}) => {
  const [tab, setTab] = useState<ContainerTab>('containers');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const [containers, setContainers] = useState<DockerContainerItem[]>([]);
  const [prefs, setPrefs] = useState<ContainerPrefs>({ pinned: [], hidden: [], autoUpdate: [], autoUpdateConfig: DEFAULT_AUTO_UPDATE_CONFIG, remarks: {} });
  const [autoUpdateNextRunAt, setAutoUpdateNextRunAt] = useState('');
  const [showAutoUpdateModal, setShowAutoUpdateModal] = useState(false);
  const [autoUpdateModalTab, setAutoUpdateModalTab] = useState<'config' | 'logs'>('config');
  const [autoUpdateDraft, setAutoUpdateDraft] = useState<ContainerAutoUpdateConfig>(DEFAULT_AUTO_UPDATE_CONFIG);
  const [autoUpdateSaving, setAutoUpdateSaving] = useState(false);
  const [forceRebuildNext, setForceRebuildNext] = useState(false);
  const [autoUpdateLive, setAutoUpdateLive] = useState<ContainerAutoUpdateLiveState | null>(null);
  const [autoUpdateRunning, setAutoUpdateRunning] = useState(false);
  const [autoUpdateReconnecting, setAutoUpdateReconnecting] = useState(false);
  const [autoUpdateElapsedSec, setAutoUpdateElapsedSec] = useState(0);
  const [autoUpdateLogsCopied, setAutoUpdateLogsCopied] = useState(false);
  const autoUpdatePollTimerRef = useRef<number | null>(null);
  const autoUpdateElapsedTimerRef = useRef<number | null>(null);
  const autoUpdateStartMsRef = useRef<number>(0);
  const autoUpdateSawDisconnectRef = useRef<boolean>(false);
  const autoUpdateLogEndRef = useRef<HTMLDivElement | null>(null);
  const [images, setImages] = useState<DockerImageItem[]>([]);
  const [volumes, setVolumes] = useState<DockerVolumeItem[]>([]);
  const [networks, setNetworks] = useState<DockerNetworkItem[]>([]);
  const [stacks, setStacks] = useState<ComposeStackItem[]>([]);
  const [apps, setApps] = useState<AppStoreTemplate[]>([]);
  const [repos, setRepos] = useState<DockerRepositoryItem[]>([]);
  const [composeTemplates, setComposeTemplates] = useState<ComposeTemplateItem[]>([]);
  const [dockerSettings, setDockerSettings] = useState<DockerDaemonSettings>(DEFAULT_DOCKER_SETTINGS);

  // Filtering & Selection
  const [search, setSearch] = useState('');
  const [stateFilter, setStateFilter] = useState<'all' | 'running' | 'stopped' | 'pinned' | 'autoUpdate' | 'hidden'>('all');
  const [showHiddenInline, setShowHiddenInline] = useState(false);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);

  // Modals / Drawers
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [createForm, setCreateForm] = useState<CreateFormState>(DEFAULT_CREATE_FORM);

  const [logsTarget, setLogsTarget] = useState<DockerContainerItem | null>(null);
  const [logsText, setLogsText] = useState('');
  const [logsTail, setLogsTail] = useState(200);
  const [logsSearch, setLogsSearch] = useState('');
  const [logsAutoRefresh, setLogsAutoRefresh] = useState(false);
  const [logsCopied, setLogsCopied] = useState(false);

  const [inspectTarget, setInspectTarget] = useState<DockerContainerItem | null>(null);
  const [inspectData, setInspectData] = useState<Record<string, unknown> | null>(null);
  const [inspectMode, setInspectMode] = useState<'summary' | 'json'>('summary');

  // Remark editor
  const [editingRemarkKey, setEditingRemarkKey] = useState<string | null>(null);
  const [remarkDraft, setRemarkDraft] = useState('');

  // Image Pull
  const [pullImageRef, setPullImageRef] = useState('');
  const [pullOutput, setPullOutput] = useState('');

  // Compose Editor, Auto-Detect & Picker
  const [editingStack, setEditingStack] = useState<{
    id: string;
    name: string;
    workDir: string;
    composeFile: string;
    composeYaml: string;
  } | null>(null);
  const [stackOutput, setStackOutput] = useState('');
  const [showDetectModal, setShowDetectModal] = useState(false);
  const [detectingStacks, setDetectingStacks] = useState(false);
  const [detectedStacks, setDetectedStacks] = useState<DetectedComposeStackItem[]>([]);
  const [detectError, setDetectError] = useState('');
  const [dirPickerMode, setDirPickerMode] = useState<null | 'stack-workdir' | 'import-file'>(null);
  const [confirmStackAction, setConfirmStackAction] = useState<{
    stack: ComposeStackItem;
    action: 'rebuild' | 'down' | 'delete' | 'unregister';
  } | null>(null);

  const loadAll = useCallback(async (targetNode: string) => {
    setLoading(true);
    setErrorMsg('');
    const q = `?nodeId=${encodeURIComponent(targetNode)}`;
    try {
      const [cRes, pRes, iRes, vRes, nRes, sRes, aRes, rRes, tRes, cfgRes] = await Promise.all([
        apiRequest<{ containers?: DockerContainerItem[] }>(`/api/panel/docker/containers${q}`).catch((e) => {
          setErrorMsg(e instanceof Error ? e.message : '无法读取宿主机 Docker 状态');
          return { containers: [] };
        }),
        apiRequest<{ prefs?: ContainerPrefs; nextRunAt?: string }>(`/api/panel/docker/containers/prefs${q}`).catch(() => ({
          prefs: { pinned: [], hidden: [], autoUpdate: [], autoUpdateConfig: DEFAULT_AUTO_UPDATE_CONFIG, remarks: {} },
          nextRunAt: '',
        })),
        apiRequest<{ images?: DockerImageItem[] }>(`/api/panel/docker/images${q}`).catch(() => ({ images: [] })),
        apiRequest<{ volumes?: DockerVolumeItem[] }>(`/api/panel/docker/volumes${q}`).catch(() => ({ volumes: [] })),
        apiRequest<{ networks?: DockerNetworkItem[] }>(`/api/panel/docker/networks${q}`).catch(() => ({ networks: [] })),
        apiRequest<{ stacks?: ComposeStackItem[] }>(`/api/panel/stacks${q}`).catch(() => ({ stacks: [] })),
        apiRequest<{ templates?: AppStoreTemplate[] }>('/api/panel/appstore').catch(() => ({ templates: [] })),
        apiRequest<{ repos?: DockerRepositoryItem[] }>(`/api/panel/docker/repos${q}`).catch(() => ({ repos: [] })),
        apiRequest<{ templates?: ComposeTemplateItem[] }>(`/api/panel/docker/templates${q}`).catch(() => ({ templates: [] })),
        apiRequest<{ settings?: DockerDaemonSettings }>(`/api/panel/docker/settings${q}`).catch(() => ({ settings: DEFAULT_DOCKER_SETTINGS })),
      ]);
      setContainers(cRes.containers || []);
      const nextPrefs = pRes.prefs || { pinned: [], hidden: [], autoUpdate: [], autoUpdateConfig: DEFAULT_AUTO_UPDATE_CONFIG, remarks: {} };
      const mergedAutoCfg: ContainerAutoUpdateConfig = {
        ...DEFAULT_AUTO_UPDATE_CONFIG,
        ...(nextPrefs.autoUpdateConfig || {}),
        lastResults: nextPrefs.autoUpdateConfig?.lastResults || [],
      };
      setPrefs({
        pinned: nextPrefs.pinned || [],
        hidden: nextPrefs.hidden || [],
        autoUpdate: nextPrefs.autoUpdate || [],
        autoUpdateConfig: mergedAutoCfg,
        remarks: nextPrefs.remarks || {},
      });
      setAutoUpdateNextRunAt(pRes.nextRunAt || '');
      setImages(iRes.images || []);
      setVolumes(vRes.volumes || []);
      setNetworks(nRes.networks || []);
      setStacks(sRes.stacks || []);
      setApps(aRes.templates || []);
      setRepos(rRes.repos || []);
      setComposeTemplates(tRes.templates || []);
      if (cfgRes.settings) setDockerSettings(cfgRes.settings);
      setSelectedIds([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll(nodeId);
  }, [nodeId, loadAll]);

  const pinnedSet = useMemo(() => new Set(prefs.pinned || []), [prefs.pinned]);
  const hiddenSet = useMemo(() => new Set(prefs.hidden || []), [prefs.hidden]);
  const autoUpdateSet = useMemo(() => new Set(prefs.autoUpdate || []), [prefs.autoUpdate]);

  const isContainerHidden = useCallback(
    (c: DockerContainerItem) => hiddenSet.has(c.name || c.id) || hiddenSet.has(c.id),
    [hiddenSet]
  );

  const isContainerAutoUpdate = useCallback(
    (c: DockerContainerItem) => autoUpdateSet.has(c.name || c.id) || autoUpdateSet.has(c.id),
    [autoUpdateSet]
  );

  const containerStats = useMemo(() => {
    const hidden = containers.filter((c) => isContainerHidden(c)).length;
    const autoUpdate = containers.filter((c) => isContainerAutoUpdate(c)).length;
    const visible = containers.filter((c) => !isContainerHidden(c));
    const running = visible.filter((c) => c.state === 'running').length;
    const paused = visible.filter((c) => c.state === 'paused').length;
    const stopped = visible.length - running - paused;
    return { total: containers.length, visible: visible.length, running, paused, stopped, hidden, autoUpdate };
  }, [containers, isContainerHidden, isContainerAutoUpdate]);

  const filteredContainers = useMemo(() => {
    const kw = search.trim().toLowerCase();
    const list = containers.filter((c) => {
      const key = c.name || c.id;
      const isPinned = pinnedSet.has(key) || pinnedSet.has(c.id);
      const isHidden = isContainerHidden(c);
      const isAuto = isContainerAutoUpdate(c);
      if (stateFilter === 'hidden') {
        if (!isHidden) return false;
      } else {
        if (isHidden && !showHiddenInline) return false;
        if (stateFilter === 'running' && c.state !== 'running') return false;
        if (stateFilter === 'stopped' && c.state === 'running') return false;
        if (stateFilter === 'pinned' && !isPinned) return false;
        if (stateFilter === 'autoUpdate' && !isAuto) return false;
      }
      if (!kw) return true;
      const remark = (prefs.remarks?.[key] || prefs.remarks?.[c.id] || '').toLowerCase();
      return (
        c.name.toLowerCase().includes(kw) ||
        c.image.toLowerCase().includes(kw) ||
        (c.ports || '').toLowerCase().includes(kw) ||
        formatNetworks(c.networks).toLowerCase().includes(kw) ||
        remark.includes(kw)
      );
    });
    return list.sort((a, b) => {
      const ap = pinnedSet.has(a.name) || pinnedSet.has(a.id) ? 1 : 0;
      const bp = pinnedSet.has(b.name) || pinnedSet.has(b.id) ? 1 : 0;
      if (ap !== bp) return bp - ap;
      if (a.state === 'running' && b.state !== 'running') return -1;
      if (a.state !== 'running' && b.state === 'running') return 1;
      return a.name.localeCompare(b.name);
    });
  }, [containers, search, stateFilter, showHiddenInline, pinnedSet, prefs.remarks, isContainerHidden, isContainerAutoUpdate]);

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const toggleSelectAll = () => {
    if (selectedIds.length === filteredContainers.length && filteredContainers.length > 0) {
      setSelectedIds([]);
    } else {
      setSelectedIds(filteredContainers.map((c) => c.id));
    }
  };

  const runContainerAction = async (c: DockerContainerItem, action: 'start' | 'stop' | 'restart' | 'pause' | 'unpause' | 'remove') => {
    setBusy(true);
    setFeedback(`正在对容器 ${c.name} 执行 ${action}...`);
    try {
      await apiRequest(`/api/panel/docker/containers/${encodeURIComponent(c.id)}/${action}?nodeId=${encodeURIComponent(nodeId)}`, {
        method: 'POST',
        body: JSON.stringify({ nodeId }),
      });
      setFeedback(`容器 ${c.name} 已完成 ${action}`);
      await loadAll(nodeId);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '容器操作失败');
    } finally {
      setBusy(false);
    }
  };

  const runBatchAction = async (action: 'start' | 'stop' | 'restart') => {
    if (selectedIds.length === 0) return;
    setBusy(true);
    setFeedback(`正在批量 ${action} ${selectedIds.length} 个容器...`);
    try {
      await apiRequest('/api/panel/docker/containers/batch', {
        method: 'POST',
        body: JSON.stringify({ nodeId, containerIds: selectedIds, action }),
      });
      setFeedback(`已完成 ${selectedIds.length} 个容器的批量 ${action}`);
      await loadAll(nodeId);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '批量操作失败');
    } finally {
      setBusy(false);
    }
  };

  const togglePin = async (c: DockerContainerItem) => {
    const key = c.name || c.id;
    const nextPinned = pinnedSet.has(key)
      ? (prefs.pinned || []).filter((x) => x !== key && x !== c.id)
      : [...(prefs.pinned || []), key];
    try {
      const res = await apiRequest<{ prefs?: ContainerPrefs }>('/api/panel/docker/containers/prefs', {
        method: 'PUT',
        body: JSON.stringify({ nodeId, pinned: nextPinned }),
      });
      if (res.prefs) setPrefs(res.prefs);
      else setPrefs((prev) => ({ ...prev, pinned: nextPinned }));
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '保存置顶状态失败');
    }
  };

  const saveRemark = async (key: string) => {
    const nextRemarks = { ...(prefs.remarks || {}), [key]: remarkDraft.trim() };
    try {
      const res = await apiRequest<{ prefs?: ContainerPrefs }>('/api/panel/docker/containers/prefs', {
        method: 'PUT',
        body: JSON.stringify({ nodeId, remarks: nextRemarks }),
      });
      if (res.prefs) setPrefs(res.prefs);
      else setPrefs((prev) => ({ ...prev, remarks: nextRemarks }));
      setEditingRemarkKey(null);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '保存备注失败');
    }
  };

  const toggleHide = async (c: DockerContainerItem) => {
    const key = c.name || c.id;
    const currentlyHidden = isContainerHidden(c);
    const nextHidden = currentlyHidden
      ? (prefs.hidden || []).filter((x) => x !== key && x !== c.id)
      : Array.from(new Set([...(prefs.hidden || []), key]));
    try {
      const res = await apiRequest<{ prefs?: ContainerPrefs }>('/api/panel/docker/containers/prefs', {
        method: 'PUT',
        body: JSON.stringify({ nodeId, hidden: nextHidden }),
      });
      if (res.prefs) setPrefs({ ...prefs, ...res.prefs });
      else setPrefs((prev) => ({ ...prev, hidden: nextHidden }));
      setFeedback(currentlyHidden ? `已恢复显示容器 ${c.name}` : `已隐藏容器 ${c.name}，可在「已隐藏」筛选中随时恢复`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '更新隐藏状态失败');
    }
  };

  const restoreAllHidden = async () => {
    try {
      const res = await apiRequest<{ prefs?: ContainerPrefs }>('/api/panel/docker/containers/prefs', {
        method: 'PUT',
        body: JSON.stringify({ nodeId, hidden: [] }),
      });
      if (res.prefs) setPrefs({ ...prefs, ...res.prefs });
      else setPrefs((prev) => ({ ...prev, hidden: [] }));
      if (stateFilter === 'hidden') setStateFilter('all');
      setFeedback('已恢复显示全部隐藏容器');
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '恢复隐藏容器失败');
    }
  };

  const batchSetHidden = async (hide: boolean) => {
    if (selectedIds.length === 0) return;
    const selectedKeys = containers
      .filter((c) => selectedIds.includes(c.id))
      .map((c) => c.name || c.id);
    const nextSet = new Set(prefs.hidden || []);
    for (const k of selectedKeys) {
      if (hide) nextSet.add(k);
      else nextSet.delete(k);
    }
    const nextHidden = Array.from(nextSet);
    try {
      const res = await apiRequest<{ prefs?: ContainerPrefs }>('/api/panel/docker/containers/prefs', {
        method: 'PUT',
        body: JSON.stringify({ nodeId, hidden: nextHidden }),
      });
      if (res.prefs) setPrefs({ ...prefs, ...res.prefs });
      else setPrefs((prev) => ({ ...prev, hidden: nextHidden }));
      setSelectedIds([]);
      setFeedback(hide ? `已隐藏所选 ${selectedKeys.length} 个容器` : `已恢复显示所选 ${selectedKeys.length} 个容器`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '批量更新隐藏状态失败');
    }
  };

  const toggleAutoUpdate = async (c: DockerContainerItem) => {
    const key = c.name || c.id;
    const currentlyEnabled = isContainerAutoUpdate(c);
    const nextAuto = currentlyEnabled
      ? (prefs.autoUpdate || []).filter((x) => x !== key && x !== c.id)
      : Array.from(new Set([...(prefs.autoUpdate || []), key]));
    try {
      const res = await apiRequest<{ prefs?: ContainerPrefs }>('/api/panel/docker/containers/prefs', {
        method: 'PUT',
        body: JSON.stringify({ nodeId, autoUpdate: nextAuto }),
      });
      if (res.prefs) setPrefs({ ...prefs, ...res.prefs });
      else setPrefs((prev) => ({ ...prev, autoUpdate: nextAuto }));
      setFeedback(currentlyEnabled ? `已关闭容器 ${c.name} 的镜像自动更新` : `已开启容器 ${c.name} 的镜像自动更新`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '更新自动更新策略失败');
    }
  };

  const autoUpdateConfig: ContainerAutoUpdateConfig = useMemo(
    () => ({
      ...DEFAULT_AUTO_UPDATE_CONFIG,
      ...(prefs.autoUpdateConfig || {}),
      lastResults: prefs.autoUpdateConfig?.lastResults || [],
    }),
    [prefs.autoUpdateConfig]
  );

  const stopAutoUpdatePolling = useCallback(() => {
    if (autoUpdatePollTimerRef.current !== null) {
      window.clearTimeout(autoUpdatePollTimerRef.current);
      autoUpdatePollTimerRef.current = null;
    }
    if (autoUpdateElapsedTimerRef.current !== null) {
      window.clearInterval(autoUpdateElapsedTimerRef.current);
      autoUpdateElapsedTimerRef.current = null;
    }
  }, []);

  useEffect(() => {
    return () => {
      stopAutoUpdatePolling();
    };
  }, [stopAutoUpdatePolling]);

  useEffect(() => {
    if (showAutoUpdateModal && autoUpdateModalTab === 'logs') {
      autoUpdateLogEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
    }
  }, [showAutoUpdateModal, autoUpdateModalTab, autoUpdateLive?.logs.length]);

  const startElapsedClock = useCallback(() => {
    autoUpdateStartMsRef.current = Date.now();
    setAutoUpdateElapsedSec(0);
    if (autoUpdateElapsedTimerRef.current !== null) {
      window.clearInterval(autoUpdateElapsedTimerRef.current);
    }
    autoUpdateElapsedTimerRef.current = window.setInterval(() => {
      setAutoUpdateElapsedSec(Math.max(0, Math.floor((Date.now() - autoUpdateStartMsRef.current) / 1000)));
    }, 1000);
  }, []);

  const appendClientAutoUpdateLog = useCallback((line: string) => {
    const now = new Date();
    const ts = now.toTimeString().slice(0, 8);
    setAutoUpdateLive((prev) => {
      const base: ContainerAutoUpdateLiveState = prev || {
        nodeId,
        running: false,
        phase: 'running',
        total: 0,
        completed: 0,
        logs: [],
        results: [],
      };
      const entry = `[${ts}] ${line}`;
      if (base.logs[base.logs.length - 1] === entry) return base;
      return { ...base, logs: [...base.logs, entry] };
    });
  }, [nodeId]);

  const pollAutoUpdateStatus = useCallback(
    (targetNode: string, expectSelfRestart = false) => {
      if (autoUpdatePollTimerRef.current !== null) {
        window.clearTimeout(autoUpdatePollTimerRef.current);
        autoUpdatePollTimerRef.current = null;
      }

      const tick = async () => {
        const elapsedMs = Date.now() - autoUpdateStartMsRef.current;
        try {
          const res = await apiRequest<{
            liveState?: ContainerAutoUpdateLiveState;
            autoUpdateConfig?: ContainerAutoUpdateConfig;
            nextRunAt?: string;
          }>(`/api/panel/docker/containers/auto-update-status?nodeId=${encodeURIComponent(targetNode)}`);

          const live = res.liveState;
          if (res.autoUpdateConfig) {
            setPrefs((prev) => ({ ...prev, autoUpdateConfig: res.autoUpdateConfig }));
            setAutoUpdateDraft(res.autoUpdateConfig);
          }
          if (typeof res.nextRunAt === 'string') setAutoUpdateNextRunAt(res.nextRunAt);

          // If we were waiting for NetPulse itself to restart and it just came back online:
          if (expectSelfRestart) {
            const serverFresh = live && !live.running && live.phase === 'idle';
            if (autoUpdateSawDisconnectRef.current || serverFresh || elapsedMs > 12000) {
              stopAutoUpdatePolling();
              setAutoUpdateReconnecting(false);
              setAutoUpdateRunning(false);
              setAutoUpdateLive((prev) => ({
                ...(prev || live || { nodeId: targetNode, total: 1, completed: 1, logs: [], results: [] }),
                running: false,
                selfRestart: false,
                phase: 'completed',
                message: 'NetPulse 面板已完成自更新并恢复在线运行',
                logs: [
                  ...((prev?.logs && prev.logs.length > 0 ? prev.logs : live?.logs) || []),
                  `[${new Date().toTimeString().slice(0, 8)}] 面板服务已恢复响应，正在刷新最新容器列表与版本状态...`,
                ],
              }));
              setFeedback('NetPulse 面板已完成自更新并恢复运行');
              await loadAll(targetNode);
              return;
            }
            // Still within the initial 2s grace period before helper stops NetPulse; keep polling.
            autoUpdatePollTimerRef.current = window.setTimeout(() => void tick(), 1800);
            return;
          }

          if (live) {
            setAutoUpdateLive(live);
            if (live.running) {
              autoUpdatePollTimerRef.current = window.setTimeout(() => void tick(), 900);
              return;
            }
            if (live.selfRestart || live.phase === 'self_restarting') {
              setAutoUpdateReconnecting(true);
              autoUpdateSawDisconnectRef.current = false;
              appendClientAutoUpdateLog('独立助手容器已接管 NetPulse 自更新，面板将短暂重启，正在自动检测服务恢复...');
              autoUpdatePollTimerRef.current = window.setTimeout(() => void pollAutoUpdateStatus(targetNode, true), 2000);
              return;
            }
            // Task finished cleanly
            stopAutoUpdatePolling();
            setAutoUpdateRunning(false);
            setAutoUpdateReconnecting(false);
            setFeedback(live.message || '容器镜像拉取与重建完成');
            await loadAll(targetNode);
            return;
          }

          stopAutoUpdatePolling();
          setAutoUpdateRunning(false);
          setAutoUpdateReconnecting(false);
          await loadAll(targetNode);
        } catch {
          // Network error during update usually means NetPulse itself is restarting via the helper container.
          if (elapsedMs < 120_000) {
            if (!autoUpdateSawDisconnectRef.current) {
              autoUpdateSawDisconnectRef.current = true;
              setAutoUpdateReconnecting(true);
              appendClientAutoUpdateLog('检测到面板连接断开（新容器正在启动中），持续等待服务恢复...');
            }
            autoUpdatePollTimerRef.current = window.setTimeout(
              () => void pollAutoUpdateStatus(targetNode, true),
              2000
            );
            return;
          }
          stopAutoUpdatePolling();
          setAutoUpdateRunning(false);
          setAutoUpdateReconnecting(false);
          appendClientAutoUpdateLog('等待面板恢复超时（120 秒），请手动刷新页面或检查宿主机 docker ps 状态');
          setFeedback('等待面板恢复超时，请手动刷新页面确认容器状态');
        }
      };

      void tick();
    },
    [appendClientAutoUpdateLog, loadAll, stopAutoUpdatePolling]
  );

  const openAutoUpdateModal = async (initialTab?: 'config' | 'logs') => {
    setAutoUpdateDraft({ ...autoUpdateConfig });
    setForceRebuildNext(false);
    setAutoUpdateModalTab(initialTab || (autoUpdateRunning ? 'logs' : 'config'));
    setShowAutoUpdateModal(true);
    try {
      const res = await apiRequest<{
        liveState?: ContainerAutoUpdateLiveState;
        autoUpdateConfig?: ContainerAutoUpdateConfig;
        nextRunAt?: string;
      }>(`/api/panel/docker/containers/auto-update-status?nodeId=${encodeURIComponent(nodeId)}`);
      if (res.autoUpdateConfig) {
        setPrefs((prev) => ({ ...prev, autoUpdateConfig: res.autoUpdateConfig }));
        setAutoUpdateDraft(res.autoUpdateConfig);
      }
      if (typeof res.nextRunAt === 'string') setAutoUpdateNextRunAt(res.nextRunAt);
      if (res.liveState && (res.liveState.running || res.liveState.logs.length > 0)) {
        setAutoUpdateLive(res.liveState);
        if (res.liveState.running) {
          setAutoUpdateRunning(true);
          setAutoUpdateModalTab('logs');
          startElapsedClock();
          pollAutoUpdateStatus(nodeId, false);
        }
      }
    } catch {
      // Ignore if backend is an older build without auto-update-status endpoint
    }
  };

  const saveAutoUpdateConfig = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setAutoUpdateSaving(true);
    try {
      const res = await apiRequest<{
        autoUpdateConfig?: ContainerAutoUpdateConfig;
        prefs?: ContainerPrefs;
        nextRunAt?: string;
        message?: string;
      }>('/api/panel/docker/containers/auto-update-config', {
        method: 'PUT',
        body: JSON.stringify({
          nodeId,
          enabled: autoUpdateDraft.enabled,
          cronExpression: autoUpdateDraft.cronExpression.trim() || '0 4 * * *',
          onlyIfChanged: autoUpdateDraft.onlyIfChanged,
          cleanupOld: autoUpdateDraft.cleanupOld,
        }),
      });
      const savedCfg: ContainerAutoUpdateConfig = {
        ...DEFAULT_AUTO_UPDATE_CONFIG,
        ...(res.autoUpdateConfig || res.prefs?.autoUpdateConfig || autoUpdateDraft),
      };
      setPrefs((prev) => ({
        ...prev,
        ...(res.prefs || {}),
        autoUpdateConfig: savedCfg,
      }));
      setAutoUpdateDraft(savedCfg);
      setAutoUpdateNextRunAt(res.nextRunAt || '');
      setFeedback(res.message || '容器定时自动更新策略已保存');
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '保存定时自动更新策略失败');
    } finally {
      setAutoUpdateSaving(false);
    }
  };

  const runCheckUpdates = async (opts?: { forceRebuild?: boolean }) => {
    const forceRebuild = Boolean(opts?.forceRebuild);
    stopAutoUpdatePolling();
    autoUpdateSawDisconnectRef.current = false;
    setShowAutoUpdateModal(true);
    setAutoUpdateModalTab('logs');
    setAutoUpdateRunning(true);
    setAutoUpdateReconnecting(false);
    startElapsedClock();

    const nowTs = new Date().toTimeString().slice(0, 8);
    setAutoUpdateLive({
      nodeId,
      running: true,
      phase: 'running',
      startedAt: new Date().toISOString(),
      total: containerStats.autoUpdate,
      completed: 0,
      logs: [
        `[${nowTs}] 已点击「立即拉取并重建」（模式：${forceRebuild ? '强制重建' : '仅镜像变化时重建'}），正在连接节点...`,
      ],
      results: [],
      message: forceRebuild ? '正在拉取最新镜像并强制重建...' : '正在检查并拉取最新镜像...',
    });
    setFeedback(forceRebuild ? '正在拉取最新镜像并强制重建已启用自动更新的容器...' : '正在拉取最新镜像并在检测到更新时自动重建容器...');

    try {
      const res = await apiRequest<{
        async?: boolean;
        started?: boolean;
        message?: string;
        status?: string;
        results?: ContainerAutoUpdateResult[];
        liveState?: ContainerAutoUpdateLiveState;
        autoUpdateConfig?: ContainerAutoUpdateConfig;
        nextRunAt?: string;
      }>('/api/panel/docker/containers/check-updates', {
        method: 'POST',
        body: JSON.stringify({
          nodeId,
          forceRebuild,
          async: true,
        }),
      });

      if (res.async && res.started) {
        if (res.liveState) {
          setAutoUpdateLive(res.liveState);
        }
        pollAutoUpdateStatus(nodeId, false);
        return;
      }

      // Backward compatibility if server ran synchronously
      if (res.autoUpdateConfig) {
        setPrefs((prev) => ({ ...prev, autoUpdateConfig: res.autoUpdateConfig }));
        setAutoUpdateDraft(res.autoUpdateConfig);
      }
      if (typeof res.nextRunAt === 'string') setAutoUpdateNextRunAt(res.nextRunAt);
      const finalResults = res.liveState?.results || res.results || res.autoUpdateConfig?.lastResults || [];
      const hasSelf = finalResults.some((r) => (r.mode === 'compose-self' || r.mode === 'recreate-self') && r.status === 'updated');
      if (res.liveState) {
        setAutoUpdateLive(res.liveState);
      } else {
        setAutoUpdateLive((prev) => ({
          ...(prev || { nodeId, total: finalResults.length, completed: finalResults.length, logs: [], results: [] }),
          running: false,
          phase: hasSelf ? 'self_restarting' : res.status === 'error' ? 'error' : 'completed',
          completed: finalResults.length,
          total: finalResults.length,
          selfRestart: hasSelf,
          results: finalResults,
          message: res.message || '容器镜像拉取与重建完成',
          logs: [
            ...(prev?.logs || []),
            ...finalResults.map((r) => `[${new Date().toTimeString().slice(0, 8)}] [${r.name}] ${r.message}`),
            `[${new Date().toTimeString().slice(0, 8)}] ${res.message || '执行完成'}`,
          ],
        }));
      }
      if (hasSelf) {
        setAutoUpdateReconnecting(true);
        pollAutoUpdateStatus(nodeId, true);
        return;
      }
      stopAutoUpdatePolling();
      setAutoUpdateRunning(false);
      setFeedback(res.message || '容器镜像拉取与重建完成');
      await loadAll(nodeId);
    } catch (err) {
      const msg = err instanceof Error ? err.message : '拉取镜像并重建容器失败';
      // If the task is already running on the node (409), seamlessly attach to its live stream.
      if (msg.includes('正在执行容器自动更新任务')) {
        appendClientAutoUpdateLog('检测到该节点已有自动更新任务正在进行，已自动接入实时日志流...');
        pollAutoUpdateStatus(nodeId, false);
        return;
      }
      // If connection dropped mid-request during self-update, enter auto-reconnect mode instead of showing a dead error.
      if (/Failed to fetch|NetworkError|Load failed|502|503|504/i.test(msg)) {
        autoUpdateSawDisconnectRef.current = true;
        setAutoUpdateReconnecting(true);
        appendClientAutoUpdateLog('请求期间连接中断（可能正在执行面板自更新重启），正在自动检测服务恢复...');
        pollAutoUpdateStatus(nodeId, true);
        return;
      }
      stopAutoUpdatePolling();
      setAutoUpdateRunning(false);
      setAutoUpdateReconnecting(false);
      setAutoUpdateLive((prev) => ({
        ...(prev || { nodeId, total: 0, completed: 0, logs: [], results: [] }),
        running: false,
        phase: 'error',
        message: msg,
        logs: [...(prev?.logs || []), `[${new Date().toTimeString().slice(0, 8)}] 执行失败：${msg}`],
      }));
      setFeedback(msg);
    }
  };

  const copyAutoUpdateLogs = async () => {
    const text = (autoUpdateLive?.logs || []).join('\n');
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setAutoUpdateLogsCopied(true);
      window.setTimeout(() => setAutoUpdateLogsCopied(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleCreateContainer = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!createForm.image.trim()) return;
    setBusy(true);
    setFeedback(`正在基于 ${createForm.image} 创建容器...`);
    try {
      const splitLines = (s: string) => s.split('\n').map((x) => x.trim()).filter(Boolean);
      await apiRequest('/api/panel/docker/containers', {
        method: 'POST',
        body: JSON.stringify({
          nodeId,
          name: createForm.name.trim(),
          image: createForm.image.trim(),
          restartPolicy: createForm.restartPolicy,
          network: createForm.network.trim(),
          ports: splitLines(createForm.portsText),
          volumes: splitLines(createForm.volumesText),
          envs: splitLines(createForm.envsText),
          command: createForm.command.trim(),
        }),
      });
      setShowCreateModal(false);
      setCreateForm(DEFAULT_CREATE_FORM);
      setFeedback('容器创建并启动成功');
      await loadAll(nodeId);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '创建容器失败');
    } finally {
      setBusy(false);
    }
  };

  const fetchLogs = useCallback(async (c: DockerContainerItem, tail: number) => {
    try {
      const res = await apiRequest<{ logs?: string }>(
        `/api/panel/docker/containers/${encodeURIComponent(c.id)}/logs?nodeId=${encodeURIComponent(nodeId)}&tail=${tail}`
      );
      setLogsText(res.logs || '(无日志输出)');
    } catch (err) {
      setLogsText(`读取日志失败: ${err instanceof Error ? err.message : '未知错误'}`);
    }
  }, [nodeId]);

  useEffect(() => {
    if (!logsTarget) return;
    void fetchLogs(logsTarget, logsTail);
  }, [logsTarget, logsTail, fetchLogs]);

  useEffect(() => {
    if (!logsTarget || !logsAutoRefresh) return;
    const timer = window.setInterval(() => {
      void fetchLogs(logsTarget, logsTail);
    }, 3000);
    return () => window.clearInterval(timer);
  }, [logsTarget, logsTail, logsAutoRefresh, fetchLogs]);

  const openInspect = async (c: DockerContainerItem) => {
    setInspectTarget(c);
    setInspectData(null);
    setInspectMode('summary');
    try {
      const res = await apiRequest<{ inspect?: Record<string, unknown> }>(
        `/api/panel/docker/containers/${encodeURIComponent(c.id)}/inspect?nodeId=${encodeURIComponent(nodeId)}`
      );
      setInspectData(res.inspect || {});
    } catch (err) {
      setInspectData({ error: err instanceof Error ? err.message : 'Inspect 失败' });
    }
  };

  const handlePullImage = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pullImageRef.trim()) return;
    setBusy(true);
    setPullOutput(`正在拉取镜像 ${pullImageRef.trim()}...`);
    try {
      const res = await apiRequest<{ output?: string }>('/api/panel/docker/images/pull', {
        method: 'POST',
        body: JSON.stringify({ nodeId, image: pullImageRef.trim() }),
      });
      setPullOutput(res.output || '镜像拉取成功');
      setPullImageRef('');
      await loadAll(nodeId);
    } catch (err) {
      setPullOutput(err instanceof Error ? err.message : '拉取镜像失败');
    } finally {
      setBusy(false);
    }
  };

  const handleRemoveImage = async (img: DockerImageItem, force = false) => {
    setBusy(true);
    try {
      await apiRequest(
        `/api/panel/docker/images/${encodeURIComponent(img.id)}?nodeId=${encodeURIComponent(nodeId)}&force=${force}`,
        { method: 'DELETE' }
      );
      setFeedback(`镜像 ${img.repository}:${img.tag} 已删除`);
      await loadAll(nodeId);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '删除镜像失败');
    } finally {
      setBusy(false);
    }
  };

  const isSelfStack = (st: ComposeStackItem): boolean => {
    const n = st.name.toLowerCase();
    const w = st.workDir.toLowerCase();
    return n === 'netpulse' || (n.includes('netpulse') && w.includes('netpulse'));
  };

  const handleDetectStacks = async () => {
    setShowDetectModal(true);
    setDetectingStacks(true);
    setDetectError('');
    try {
      const res = await apiRequest<{ detected?: DetectedComposeStackItem[] }>(
        `/api/panel/stacks/detect?nodeId=${encodeURIComponent(nodeId)}`
      );
      setDetectedStacks(res.detected || []);
    } catch (err) {
      setDetectedStacks([]);
      setDetectError(err instanceof Error ? err.message : '自动检测 Compose 项目失败');
    } finally {
      setDetectingStacks(false);
    }
  };

  const handleImportStack = async (payload: { name: string; workDir: string; composeFile?: string }) => {
    setBusy(true);
    setStackOutput(`正在导入编排 ${payload.name} (${payload.composeFile || payload.workDir})...`);
    try {
      const res = await apiRequest<{ stack?: ComposeStackItem; output?: string }>('/api/panel/stacks/import', {
        method: 'POST',
        body: JSON.stringify({
          nodeId,
          name: payload.name,
          workDir: payload.workDir,
          composeFile: payload.composeFile || '',
        }),
      });
      setStackOutput(res.output || `已导入编排 ${payload.name}`);
      setFeedback(res.output || `已导入编排 ${payload.name}`);
      await loadAll(nodeId);
      if (showDetectModal) {
        const refreshRes = await apiRequest<{ detected?: DetectedComposeStackItem[] }>(
          `/api/panel/stacks/detect?nodeId=${encodeURIComponent(nodeId)}`
        ).catch(() => null);
        if (refreshRes?.detected) setDetectedStacks(refreshRes.detected);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : '导入 Compose 项目失败';
      setStackOutput(msg);
      setFeedback(msg);
    } finally {
      setBusy(false);
    }
  };

  const handleImportPickedFile = (dirPath: string, filePath: string) => {
    const base = dirPath.replace(/\/+$/, '').split('/').filter(Boolean).pop() || 'imported-stack';
    const cleanName = base.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '') || 'imported-stack';
    void handleImportStack({ name: cleanName, workDir: dirPath, composeFile: filePath });
  };

  const saveComposeStack = async (deployNow: boolean) => {
    if (!editingStack || !editingStack.name.trim()) return;
    setBusy(true);
    setStackOutput(deployNow ? '正在保存并执行 docker compose up -d ...' : '正在保存编排配置...');
    try {
      const res = await apiRequest<{ output?: string }>('/api/panel/stacks', {
        method: 'POST',
        body: JSON.stringify({
          id: editingStack.id,
          nodeId,
          name: editingStack.name.trim(),
          workDir: editingStack.workDir.trim(),
          composeFile: editingStack.composeFile.trim(),
          composeYaml: editingStack.composeYaml,
          deployNow,
        }),
      });
      setStackOutput(res.output || '编排已保存');
      setEditingStack(null);
      await loadAll(nodeId);
    } catch (err) {
      setStackOutput(err instanceof Error ? err.message : '保存 Compose 失败');
    } finally {
      setBusy(false);
    }
  };

  const runStackAction = async (
    stack: ComposeStackItem,
    action: 'up' | 'rebuild' | 'down' | 'restart' | 'pull' | 'unregister' | 'delete'
  ) => {
    setBusy(true);
    const labelMap: Record<typeof action, string> = {
      up: '启动 (up -d)',
      rebuild: '重新构建 (up -d --build)',
      down: '停止并移除容器 (down)',
      restart: '重启 (restart)',
      pull: '拉取镜像 (pull)',
      unregister: '仅从面板移除记录',
      delete: '停止并删除记录',
    };
    setStackOutput(
      action === 'rebuild' && isSelfStack(stack)
        ? `正在对当前面板 ${stack.name} 执行重新构建，过程中面板可能会短暂断开几秒，完成后请刷新页面...`
        : `正在对编排 ${stack.name} 执行 ${labelMap[action]}...`
    );
    try {
      const res = await apiRequest<{ output?: string }>(
        `/api/panel/stacks/${encodeURIComponent(stack.id)}/${action}`,
        { method: 'POST', body: '{}' }
      );
      setStackOutput(res.output || `编排 ${stack.name} 已完成 ${labelMap[action]}`);
      await loadAll(nodeId);
    } catch (err) {
      setStackOutput(err instanceof Error ? err.message : '编排操作失败');
    } finally {
      setBusy(false);
    }
  };

  const filteredLogLines = useMemo(() => {
    if (!logsSearch.trim()) return logsText;
    const kw = logsSearch.trim().toLowerCase();
    return logsText
      .split('\n')
      .filter((line) => line.toLowerCase().includes(kw))
      .join('\n') || '(未找到匹配日志行)';
  }, [logsText, logsSearch]);

  const inspectSummary = useMemo(() => {
    if (!inspectData) return null;
    const cfg = (inspectData.Config as Record<string, unknown>) || {};
    const hostCfg = (inspectData.HostConfig as Record<string, unknown>) || {};
    const netSettings = (inspectData.NetworkSettings as Record<string, unknown>) || {};
    const mounts = Array.isArray(inspectData.Mounts) ? (inspectData.Mounts as Array<Record<string, unknown>>) : [];
    const envs = Array.isArray(cfg.Env) ? (cfg.Env as string[]) : [];
    const restartPol = (hostCfg.RestartPolicy as Record<string, unknown>)?.Name as string | undefined;
    const networksMap = (netSettings.Networks as Record<string, Record<string, unknown>>) || {};
    const ips = Object.entries(networksMap).map(([netName, v]) => `${netName}: ${String(v.IPAddress || '-')}`);
    return {
      restartPolicy: restartPol || '-',
      networkMode: String(hostCfg.NetworkMode || '-'),
      ips,
      mounts: mounts.map((m) => `${String(m.Source || '')} → ${String(m.Destination || '')}`),
      envs,
    };
  }, [inspectData]);

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight flex items-center gap-1.5">
            <span>容器与编排中心</span>
            <HelpTip text="统一管理本机或远程节点的 Docker 容器、Compose 编排、镜像、网络与存储卷。已通过命令行启动的 Compose 项目可在「Compose 编排」页自动检测并一键导入。" />
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            全生命周期管理宿主机与远程节点 Docker 容器、Compose 编排、镜像、数据卷与网络
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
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
            onClick={() => {
              setCreateForm(DEFAULT_CREATE_FORM);
              setShowCreateModal(true);
            }}
            className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            创建容器
          </button>
          <button
            type="button"
            onClick={() => void loadAll(nodeId)}
            disabled={loading}
            className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
          <div className="text-xs text-slate-500 dark:text-slate-400">容器总数</div>
          <div className="text-xl font-semibold tabular-nums mt-0.5">{containerStats.total}</div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums mt-0.5">
            运行 {containerStats.running} · 停止 {containerStats.stopped}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
          <div className="text-xs text-slate-500 dark:text-slate-400">Compose 编排</div>
          <div className="text-xl font-semibold tabular-nums mt-0.5">{stacks.length}</div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">YAML 多服务编排</div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
          <div className="text-xs text-slate-500 dark:text-slate-400">本地镜像</div>
          <div className="text-xl font-semibold tabular-nums mt-0.5">{images.length}</div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">支持拉取与清理</div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
          <div className="text-xs text-slate-500 dark:text-slate-400">持久化数据卷</div>
          <div className="text-xl font-semibold tabular-nums mt-0.5">{volumes.length}</div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">可直达文件管理</div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3 col-span-2 lg:col-span-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Docker 网络</div>
          <div className="text-xl font-semibold tabular-nums mt-0.5">{networks.length}</div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">bridge / host / 自定义</div>
        </div>
      </div>

      <FloatingNotice
        message={errorMsg}
        type="warning"
        onClose={() => setErrorMsg('')}
      />
      <FloatingNotice
        message={feedback}
        type="auto"
        onClose={() => setFeedback('')}
      />

      {/* Sub-navigation Tabs matching reference screenshot */}
      <div className="border-b border-slate-200 dark:border-slate-800 flex items-center gap-5 text-xs font-medium overflow-x-auto">
        {([
          { id: 'containers', label: `容器 (${containerStats.visible})`, icon: Box },
          { id: 'compose', label: `Compose 编排 (${stacks.length})`, icon: FileCode2 },
          { id: 'images', label: `镜像 (${images.length})`, icon: Layers },
          { id: 'networks', label: `网络 (${networks.length})`, icon: Network },
          { id: 'volumes', label: `存储卷 (${volumes.length})`, icon: HardDrive },
          { id: 'repos', label: `仓库管理 (${repos.length})`, icon: Database },
          { id: 'templates', label: `Compose 模板 (${composeTemplates.length + apps.length})`, icon: Store },
          { id: 'settings', label: '设置', icon: Settings },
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

      {/* TAB 1: CONTAINERS */}
      {tab === 'containers' && (
        <div className="space-y-3">
          {/* Filter + Search + Hidden Controls + Batch Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex items-center p-0.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-100/70 dark:bg-slate-900 overflow-x-auto">
                {([
                  { id: 'all', label: `全部 (${containerStats.visible})` },
                  { id: 'running', label: `运行中 (${containerStats.running})` },
                  { id: 'stopped', label: `已停止 (${containerStats.stopped})` },
                  { id: 'pinned', label: `置顶 (${(prefs.pinned || []).length})` },
                  { id: 'autoUpdate', label: `自动更新 (${containerStats.autoUpdate})` },
                  { id: 'hidden', label: `已隐藏 (${containerStats.hidden})` },
                ] as const).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setStateFilter(item.id)}
                    className={`px-2.5 py-1 rounded text-xs font-medium whitespace-nowrap transition-colors ${
                      stateFilter === item.id
                        ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="搜索容器名、镜像、端口或备注..."
                  className="h-8 pl-8 pr-3 w-56 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs focus:outline-none focus:border-blue-500"
                />
              </div>

              {containerStats.hidden > 0 && stateFilter !== 'hidden' && (
                <button
                  type="button"
                  onClick={() => setShowHiddenInline((v) => !v)}
                  className={`h-8 px-2.5 rounded-md border text-xs inline-flex items-center gap-1.5 whitespace-nowrap ${
                    showHiddenInline
                      ? 'border-blue-400 bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300'
                      : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300'
                  }`}
                >
                  {showHiddenInline ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  {showHiddenInline ? '隐藏已折叠项' : `显示已隐藏 (${containerStats.hidden})`}
                </button>
              )}

              {containerStats.hidden > 0 && (
                <button
                  type="button"
                  onClick={() => void restoreAllHidden()}
                  className="h-8 px-2.5 rounded-md border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300 text-xs font-medium inline-flex items-center gap-1 whitespace-nowrap"
                >
                  <Eye className="w-3.5 h-3.5" />
                  全部恢复显示
                </button>
              )}

              <button
                type="button"
                onClick={() => void openAutoUpdateModal()}
                className={`h-8 px-2.5 rounded-md border text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap transition-colors ${
                  autoUpdateConfig.enabled
                    ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300'
                    : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                }`}
              >
                <Clock className="w-3.5 h-3.5" />
                {autoUpdateConfig.enabled ? `定时更新 (${autoUpdateConfig.cronExpression})` : '定时更新策略'}
              </button>

              {containerStats.autoUpdate > 0 && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    if (autoUpdateRunning) {
                      void openAutoUpdateModal('logs');
                    } else {
                      void runCheckUpdates();
                    }
                  }}
                  className={`h-8 px-2.5 rounded-md border text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50 transition-colors ${
                    autoUpdateRunning
                      ? 'border-blue-400 dark:border-blue-700 bg-blue-600 text-white'
                      : 'border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 text-blue-700 dark:text-blue-300 hover:bg-blue-100/80 dark:hover:bg-blue-950/60'
                  }`}
                >
                  {autoUpdateRunning ? (
                    <>
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                      {autoUpdateReconnecting ? `面板重启重连中 (${autoUpdateElapsedSec}s)` : `正在重建... 查看日志`}
                    </>
                  ) : (
                    <>
                      <ArrowUpCircle className="w-3.5 h-3.5" />
                      立即拉取并重建
                    </>
                  )}
                </button>
              )}
            </div>

            {selectedIds.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                <span className="text-slate-500 dark:text-slate-400 tabular-nums mr-1">已选 {selectedIds.length} 项</span>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void runBatchAction('start')}
                  className="h-7 px-2.5 rounded border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300 font-medium hover:bg-emerald-100"
                >
                  批量启动
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void runBatchAction('stop')}
                  className="h-7 px-2.5 rounded border border-amber-200 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/30 text-amber-700 dark:text-amber-300 font-medium hover:bg-amber-100"
                >
                  批量停止
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void runBatchAction('restart')}
                  className="h-7 px-2.5 rounded border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 text-blue-700 dark:text-blue-300 font-medium hover:bg-blue-100"
                >
                  批量重启
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void batchSetHidden(stateFilter !== 'hidden')}
                  className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 font-medium hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  {stateFilter === 'hidden' ? '批量恢复显示' : '批量隐藏'}
                </button>
              </div>
            )}
          </div>

          {stateFilter === 'autoUpdate' && (
            <div className="rounded-lg border border-blue-200/80 dark:border-blue-900/50 bg-blue-50/60 dark:bg-blue-950/20 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-700 dark:text-slate-200">
                <span className="inline-flex items-center gap-1.5 font-medium">
                  <Clock className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
                  定时调度：
                  <span className={autoUpdateConfig.enabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-500'}>
                    {autoUpdateConfig.enabled ? `已启用 (${autoUpdateConfig.cronExpression} UTC)` : '未启用'}
                  </span>
                </span>
                {autoUpdateConfig.enabled && autoUpdateNextRunAt && (
                  <span className="text-slate-500 dark:text-slate-400">
                    下次执行：{formatAutoUpdateTime(autoUpdateNextRunAt)}
                  </span>
                )}
                {autoUpdateConfig.lastRunAt && (
                  <span className="text-slate-500 dark:text-slate-400">
                    上次：{formatAutoUpdateTime(autoUpdateConfig.lastRunAt)} · {autoUpdateConfig.lastSummary || autoUpdateConfig.lastStatus}
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={() => void openAutoUpdateModal()}
                className="text-blue-600 dark:text-blue-400 hover:underline font-medium whitespace-nowrap"
              >
                配置计划与查看结果
              </button>
            </div>
          )}

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800 whitespace-nowrap">
                <tr>
                  <th className="py-2.5 pl-3 pr-2 w-8">
                    <input
                      type="checkbox"
                      checked={filteredContainers.length > 0 && selectedIds.length === filteredContainers.length}
                      onChange={toggleSelectAll}
                      aria-label="全选容器"
                    />
                  </th>
                  <th className="py-2.5 px-3 font-medium min-w-[240px]">容器名称 / 备注</th>
                  <th className="py-2.5 px-3 font-medium">状态</th>
                  <th className="py-2.5 px-3 font-medium min-w-[200px]">镜像 / 自动更新</th>
                  <th className="py-2.5 px-3 font-medium min-w-[180px]">端口与网络</th>
                  <th className="py-2.5 px-3 font-medium text-right">生命周期与运维</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {filteredContainers.map((c) => {
                  const key = c.name || c.id;
                  const isPinned = pinnedSet.has(key) || pinnedSet.has(c.id);
                  const isHidden = isContainerHidden(c);
                  const isAutoUpdate = isContainerAutoUpdate(c);
                  const remark = prefs.remarks?.[key] || prefs.remarks?.[c.id] || '';
                  const isRunning = c.state === 'running';
                  const isPaused = c.state === 'paused';
                  return (
                    <tr key={c.id} className={`hover:bg-slate-50/70 dark:hover:bg-slate-800/40 ${isHidden ? 'opacity-70' : ''}`}>
                      <td className="py-2.5 pl-3 pr-2 align-top">
                        <input
                          type="checkbox"
                          checked={selectedIds.includes(c.id)}
                          onChange={() => toggleSelect(c.id)}
                          aria-label={`选择 ${c.name}`}
                        />
                      </td>
                      <td className="py-2.5 px-3 align-top">
                        <div className="flex items-center gap-1.5 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => void togglePin(c)}
                            title={isPinned ? '取消置顶' : '置顶容器'}
                            className={`p-0.5 rounded shrink-0 transition-colors ${
                              isPinned ? 'text-blue-600 dark:text-blue-400' : 'text-slate-300 dark:text-slate-600 hover:text-slate-500'
                            }`}
                          >
                            <Pin className="w-3.5 h-3.5" />
                          </button>
                          <span
                            className="font-mono font-semibold text-slate-900 dark:text-slate-100 max-w-[260px] xl:max-w-[340px] 2xl:max-w-[460px] truncate"
                            title={c.name}
                          >
                            {c.name}
                          </span>
                          <span className="font-mono text-[11px] text-slate-400 shrink-0">{c.shortId || c.id.slice(0, 12)}</span>
                          {isHidden && (
                            <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-500 text-[10px] shrink-0">
                              已隐藏
                            </span>
                          )}
                        </div>
                        {editingRemarkKey === key ? (
                          <div className="flex items-center gap-1 mt-1 whitespace-nowrap">
                            <input
                              value={remarkDraft}
                              onChange={(e) => setRemarkDraft(e.target.value)}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter') void saveRemark(key);
                                if (e.key === 'Escape') setEditingRemarkKey(null);
                              }}
                              placeholder="输入备注..."
                              autoFocus
                              className="h-6 px-2 w-48 rounded border border-blue-400 bg-white dark:bg-slate-950 text-[11px]"
                            />
                            <button type="button" onClick={() => void saveRemark(key)} className="text-[11px] text-blue-600 hover:underline">保存</button>
                            <button type="button" onClick={() => setEditingRemarkKey(null)} className="text-[11px] text-slate-400 hover:underline">取消</button>
                          </div>
                        ) : (
                          <div className="mt-0.5 flex items-center gap-1 text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                            <span className="max-w-[260px] xl:max-w-[360px] truncate" title={remark || ''}>{remark || '无备注'}</span>
                            <button
                              type="button"
                              onClick={() => {
                                setEditingRemarkKey(key);
                                setRemarkDraft(remark);
                              }}
                              title="编辑备注"
                              className="text-slate-400 hover:text-blue-600 shrink-0"
                            >
                              <Edit3 className="w-3 h-3" />
                            </button>
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 px-3 align-top whitespace-nowrap">
                        <div className={`font-medium ${isRunning ? 'text-emerald-600 dark:text-emerald-400' : isPaused ? 'text-amber-600 dark:text-amber-400' : 'text-slate-500'}`}>
                          {isRunning ? '运行中' : isPaused ? '已暂停' : '已停止'}
                        </div>
                        <div className="text-[11px] text-slate-400 font-mono tabular-nums mt-0.5">{c.status}</div>
                      </td>
                      <td className="py-2.5 px-3 align-top">
                        <div className="font-mono text-slate-600 dark:text-slate-300 max-w-[240px] xl:max-w-[320px] 2xl:max-w-[420px] truncate" title={c.image}>
                          {c.image}
                        </div>
                        <button
                          type="button"
                          onClick={() => void toggleAutoUpdate(c)}
                          title="开启后将按定时策略自动拉取最新镜像并重建容器（Compose 优先 force-recreate，独立容器保留配置并支持失败自动回滚）"
                          className={`mt-1 inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-medium border whitespace-nowrap transition-colors ${
                            isAutoUpdate
                              ? 'border-blue-300 dark:border-blue-800 bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                              : 'border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/60 text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                          }`}
                        >
                          <ArrowUpCircle className="w-3 h-3" />
                          {isAutoUpdate ? '自动更新：开' : '自动更新：关'}
                        </button>
                      </td>
                      <td className="py-2.5 px-3 align-top">
                        <div className="font-mono text-[11px] text-slate-700 dark:text-slate-300 max-w-[240px] xl:max-w-[320px] 2xl:max-w-[420px] truncate" title={c.ports || ''}>
                          {c.ports || '无公开端口映射'}
                        </div>
                        <div className="text-[11px] text-slate-400 font-mono mt-0.5 whitespace-nowrap">
                          网络: {formatNetworks(c.networks)}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 align-top text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          {isRunning && (
                            <button
                              type="button"
                              onClick={() => onOpenDockerTerminal({ nodeId, containerId: c.id, containerName: c.name })}
                              title="进入容器终端 (docker exec)"
                              className="h-7 px-2 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 inline-flex items-center gap-1 text-[11px] font-medium"
                            >
                              <TerminalIcon className="w-3 h-3" />
                              终端
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => setLogsTarget(c)}
                            title="实时日志"
                            className="h-7 px-2 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 inline-flex items-center gap-1 text-[11px] font-medium"
                          >
                            <ScrollText className="w-3 h-3" />
                            日志
                          </button>
                          <button
                            type="button"
                            onClick={() => void openInspect(c)}
                            title="详情 Inspect"
                            className="h-7 px-2 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 inline-flex items-center gap-1 text-[11px] font-medium"
                          >
                            <Info className="w-3 h-3" />
                            详情
                          </button>
                          <button
                            type="button"
                            onClick={() => void toggleHide(c)}
                            title={isHidden ? '恢复显示该容器' : '在默认列表中隐藏该容器'}
                            className={`h-7 px-2 rounded border inline-flex items-center gap-1 text-[11px] font-medium ${
                              isHidden
                                ? 'border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300'
                                : 'border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300'
                            }`}
                          >
                            {isHidden ? <Eye className="w-3 h-3" /> : <EyeOff className="w-3 h-3" />}
                            {isHidden ? '恢复' : '隐藏'}
                          </button>
                          <span className="w-px h-4 bg-slate-200 dark:bg-slate-800 mx-0.5" />
                          {!isRunning && !isPaused && (
                            <button type="button" disabled={busy} onClick={() => void runContainerAction(c, 'start')} title="启动" className="p-1.5 rounded hover:bg-emerald-50 dark:hover:bg-emerald-950/40 text-emerald-600"><Play className="w-3.5 h-3.5" /></button>
                          )}
                          {isRunning && (
                            <button type="button" disabled={busy} onClick={() => void runContainerAction(c, 'stop')} title="停止" className="p-1.5 rounded hover:bg-amber-50 dark:hover:bg-amber-950/40 text-amber-600"><Square className="w-3.5 h-3.5" /></button>
                          )}
                          {isRunning && (
                            <button type="button" disabled={busy} onClick={() => void runContainerAction(c, 'pause')} title="暂停" className="p-1.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-500"><Pause className="w-3.5 h-3.5" /></button>
                          )}
                          {isPaused && (
                            <button type="button" disabled={busy} onClick={() => void runContainerAction(c, 'unpause')} title="恢复" className="p-1.5 rounded hover:bg-emerald-50 dark:hover:bg-emerald-950/40 text-emerald-600"><Play className="w-3.5 h-3.5" /></button>
                          )}
                          <button type="button" disabled={busy} onClick={() => void runContainerAction(c, 'restart')} title="重启" className="p-1.5 rounded hover:bg-blue-50 dark:hover:bg-blue-950/40 text-blue-600"><RotateCw className="w-3.5 h-3.5" /></button>
                          <button type="button" disabled={busy} onClick={() => void runContainerAction(c, 'remove')} title="强制删除" className="p-1.5 rounded hover:bg-red-50 dark:hover:bg-red-950/40 text-red-600"><Trash2 className="w-3.5 h-3.5" /></button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
                {filteredContainers.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-10 text-center text-slate-400">
                      {loading ? '正在读取容器列表...' : '未找到匹配的容器，可点击右上角“创建容器”或通过 Compose 编排部署'}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: COMPOSE STACKS */}
      {tab === 'compose' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="text-xs text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
              <span>通过标准 docker-compose.yml 声明式管理多容器应用，支持自动检测导入（包括 NetPulse 自身）与后台直接重新构建</span>
              <HelpTip text="如果你原本是通过 SSH 用 docker compose up -d 启动的（例如 NetPulse 自身），点击右侧「自动检测并导入」即可自动读取容器的 Compose 标签并纳入管理，之后可直接在后台点击「重新构建」执行 up -d --build。注意：容器化部署的 NetPulse 需已将对应的 Compose 目录挂载到容器内。" />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void handleDetectStacks()}
                className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
              >
                <Search className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
                自动检测并导入
              </button>
              <button
                type="button"
                onClick={() => setDirPickerMode('import-file')}
                className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
              >
                <FolderOpen className="w-3.5 h-3.5 text-amber-500" />
                导入已有文件
              </button>
              <button
                type="button"
                onClick={() =>
                  setEditingStack({
                    id: '',
                    name: '',
                    workDir: '',
                    composeFile: 'docker-compose.yml',
                    composeYaml: `services:\n  app:\n    image: nginx:alpine\n    restart: unless-stopped\n    ports:\n      - "8080:80"\n`,
                  })
                }
                className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
              >
                <Plus className="w-3.5 h-3.5" />
                新建 Compose 编排
              </button>
            </div>
          </div>

          {editingStack && (
            <div className="rounded-lg border border-blue-200 dark:border-blue-900/60 bg-white dark:bg-slate-900 p-4 space-y-3">
              <div className="flex items-center justify-between">
                <div className="text-sm font-semibold flex items-center gap-1.5">
                  <span>{editingStack.id ? `编辑编排: ${editingStack.name}` : '新建 Docker Compose 编排'}</span>
                  <HelpTip text="保存时会把 YAML 写入「工作目录」下的 Compose 文件；如果勾选启动或点击「保存并启动」，会执行 docker compose up -d --remove-orphans。" />
                </div>
                <button type="button" onClick={() => setEditingStack(null)} className="text-slate-400 hover:text-slate-700"><X className="w-4 h-4" /></button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <label className="flex items-center gap-1 text-xs text-slate-500 mb-1">
                    <span>编排名称 (英文字母/数字/短横线)</span>
                    <HelpTip text="对应 docker compose -p 的项目名（project name）。导入已有项目时请保持与原项目名一致，避免重复创建容器。" />
                  </label>
                  <input
                    value={editingStack.name}
                    onChange={(e) => setEditingStack({ ...editingStack, name: e.target.value })}
                    placeholder="my-service-stack"
                    className="w-full h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                  />
                </div>
                <div>
                  <label className="flex items-center gap-1 text-xs text-slate-500 mb-1">
                    <span>工作目录 (默认即 compose 文件所在目录)</span>
                    <HelpTip text="工作目录就是存放 docker-compose.yml 的文件夹，YAML 中的相对路径（如 ./data、./.env）和 build context 都会基于它解析。新建时留空会自动创建 /opt/netpulse/data/stacks/<编排名称>；只有需要放到其他目录或管理已有项目时才需要修改。" />
                  </label>
                  <div className="flex items-center gap-1.5">
                    <input
                      value={editingStack.workDir}
                      onChange={(e) => setEditingStack({ ...editingStack, workDir: e.target.value })}
                      placeholder="留空自动创建 /opt/netpulse/data/stacks/..."
                      className="flex-1 min-w-0 h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                    />
                    <button
                      type="button"
                      onClick={() => setDirPickerMode('stack-workdir')}
                      className="h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs inline-flex items-center gap-1 shrink-0"
                      title="浏览并选择工作目录"
                    >
                      <FolderOpen className="w-3.5 h-3.5" />
                      选择
                    </button>
                  </div>
                </div>
                <div>
                  <label className="flex items-center gap-1 text-xs text-slate-500 mb-1">
                    <span>Compose 文件名 (可选)</span>
                    <HelpTip align="right" text="默认使用工作目录下的 docker-compose.yml。如果原项目使用 compose.yaml 或 docker-compose.prod.yml，可在此填写。" />
                  </label>
                  <input
                    value={editingStack.composeFile}
                    onChange={(e) => setEditingStack({ ...editingStack, composeFile: e.target.value })}
                    placeholder="docker-compose.yml"
                    className="w-full h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                  />
                </div>
              </div>
              <div>
                <label className="flex items-center gap-1 text-xs text-slate-500 mb-1">
                  <span>docker-compose.yml</span>
                  <HelpTip text="支持标准 Docker Compose YAML 语法（services / volumes / networks / build 等）。修改后保存即可生效。" />
                </label>
                <textarea
                  rows={12}
                  value={editingStack.composeYaml}
                  onChange={(e) => setEditingStack({ ...editingStack, composeYaml: e.target.value })}
                  className="w-full p-3 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-950 text-slate-100 font-mono text-xs leading-relaxed"
                />
              </div>
              <div className="flex items-center justify-end gap-2">
                <button type="button" disabled={busy} onClick={() => void saveComposeStack(false)} className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 text-xs font-medium hover:bg-slate-50 dark:hover:bg-slate-800">
                  仅保存配置
                </button>
                <button type="button" disabled={busy} onClick={() => void saveComposeStack(true)} className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium">
                  保存并启动 (up -d)
                </button>
              </div>
            </div>
          )}

          {stackOutput && (
            <pre className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 text-slate-200 p-3 text-[11px] font-mono overflow-x-auto max-h-48 whitespace-pre-wrap">
              {stackOutput}
            </pre>
          )}

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">编排名称</th>
                  <th className="py-2.5 px-4 font-medium">
                    <span className="inline-flex items-center gap-1">
                      <span>工作目录</span>
                      <HelpTip text="Compose 文件所在目录，所有相对挂载路径（./xxx）和 build 上下文均基于此目录解析。" />
                    </span>
                  </th>
                  <th className="py-2.5 px-4 font-medium">状态</th>
                  <th className="py-2.5 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {stacks.map((st) => {
                  const self = isSelfStack(st);
                  const fileLabel = st.composeFile && st.composeFile !== `${st.workDir}/docker-compose.yml`
                    ? st.composeFile.split('/').pop()
                    : '';
                  return (
                    <tr key={st.id}>
                      <td className="py-2.5 px-4 font-mono font-semibold whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5">
                          <span>{st.name}</span>
                          {self && (
                            <span className="px-1.5 py-0.5 rounded bg-blue-50 dark:bg-blue-950/60 border border-blue-200 dark:border-blue-800 text-blue-700 dark:text-blue-300 text-[10px] font-sans font-medium">
                              当前面板
                            </span>
                          )}
                        </span>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-500">
                        <div className="flex flex-col gap-0.5">
                          <button type="button" onClick={() => onOpenPathInFiles(st.workDir)} className="hover:text-blue-600 hover:underline inline-flex items-center gap-1 w-fit">
                            <FolderOpen className="w-3 h-3 shrink-0" />
                            <span>{st.workDir}</span>
                          </button>
                          {fileLabel && <span className="text-[10px] text-slate-400">文件: {fileLabel}</span>}
                        </div>
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">{st.status || st.lastStatus || '已保存'}</td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-2">
                        <button
                          type="button"
                          onClick={() =>
                            setEditingStack({
                              id: st.id,
                              name: st.name,
                              workDir: st.workDir,
                              composeFile: st.composeFile || 'docker-compose.yml',
                              composeYaml: st.composeYaml,
                            })
                          }
                          className="text-blue-600 dark:text-blue-400 hover:underline"
                        >
                          编辑 YAML
                        </button>
                        <button type="button" disabled={busy} onClick={() => void runStackAction(st, 'up')} className="text-emerald-600 hover:underline">
                          Up
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => {
                            if (self) {
                              setConfirmStackAction({ stack: st, action: 'rebuild' });
                            } else {
                              void runStackAction(st, 'rebuild');
                            }
                          }}
                          className="text-indigo-600 dark:text-indigo-400 hover:underline font-medium"
                          title="执行 docker compose up -d --build --remove-orphans"
                        >
                          重新构建
                        </button>
                        <button type="button" disabled={busy} onClick={() => void runStackAction(st, 'restart')} className="text-blue-600 hover:underline">
                          重启
                        </button>
                        <button type="button" disabled={busy} onClick={() => void runStackAction(st, 'pull')} className="text-slate-600 dark:text-slate-300 hover:underline">
                          拉取更新
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => {
                            if (self) {
                              setConfirmStackAction({ stack: st, action: 'down' });
                            } else {
                              void runStackAction(st, 'down');
                            }
                          }}
                          className="text-amber-600 hover:underline"
                        >
                          Down
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => setConfirmStackAction({ stack: st, action: 'unregister' })}
                          className="text-slate-500 hover:underline"
                          title="仅从面板列表移除，不停止运行中的容器，也不删除宿主机文件"
                        >
                          仅移除
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => setConfirmStackAction({ stack: st, action: 'delete' })}
                          className="text-red-600 hover:underline"
                        >
                          删除
                        </button>
                      </td>
                    </tr>
                  );
                })}
                {stacks.length === 0 && (
                  <tr><td colSpan={4} className="py-8 text-center text-slate-400">暂无 Compose 编排项目，可点击「自动检测并导入」扫描宿主机已有项目</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: IMAGES */}
      {tab === 'images' && (
        <div className="space-y-4">
          <form onSubmit={handlePullImage} className="flex flex-wrap items-center gap-2">
            <input
              value={pullImageRef}
              onChange={(e) => setPullImageRef(e.target.value)}
              placeholder="输入镜像名称拉取，例如 nginx:alpine 或 ghcr.io/wimotek/netpulse:latest"
              className="flex-1 min-w-[260px] h-9 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-mono"
            />
            <button
              type="submit"
              disabled={busy}
              className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" />
              拉取镜像
            </button>
          </form>
          {pullOutput && (
            <pre className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 text-slate-200 p-3 text-[11px] font-mono overflow-x-auto max-h-40 whitespace-pre-wrap">
              {pullOutput}
            </pre>
          )}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">镜像仓库</th>
                  <th className="py-2.5 px-4 font-medium">标签 (Tag)</th>
                  <th className="py-2.5 px-4 font-medium">镜像 ID</th>
                  <th className="py-2.5 px-4 font-medium">大小</th>
                  <th className="py-2.5 px-4 font-medium">创建时间</th>
                  <th className="py-2.5 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {images.map((img) => {
                  const fullRef = img.tag && img.tag !== '<none>' ? `${img.repository}:${img.tag}` : img.repository;
                  return (
                    <tr key={`${img.id}-${img.repository}-${img.tag}`}>
                      <td className="py-2.5 px-4 font-mono font-medium">{img.repository}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-500">{img.tag}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-400">{img.id.slice(0, 12)}</td>
                      <td className="py-2.5 px-4 font-mono tabular-nums">{img.size}</td>
                      <td className="py-2.5 px-4 text-slate-500">{img.created}</td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-2">
                        <button
                          type="button"
                          onClick={() => {
                            setCreateForm({ ...DEFAULT_CREATE_FORM, image: fullRef });
                            setShowCreateModal(true);
                          }}
                          className="text-blue-600 dark:text-blue-400 hover:underline"
                        >
                          运行容器
                        </button>
                        <button type="button" disabled={busy} onClick={() => void handleRemoveImage(img, false)} className="text-red-600 hover:underline">
                          删除
                        </button>
                      </td>
                    </tr>
                  );
                })}
                {images.length === 0 && (
                  <tr><td colSpan={6} className="py-8 text-center text-slate-400">暂无本地 Docker 镜像</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 4: VOLUMES */}
      {tab === 'volumes' && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="py-2.5 px-4 font-medium">数据卷名称</th>
                <th className="py-2.5 px-4 font-medium">驱动</th>
                <th className="py-2.5 px-4 font-medium">宿主机挂载路径</th>
                <th className="py-2.5 px-4 font-medium text-right">快捷操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {volumes.map((v) => (
                <tr key={v.name}>
                  <td className="py-2.5 px-4 font-mono font-medium">{v.name}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-500">{v.driver}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-500 max-w-[360px] truncate" title={v.mountpoint}>{v.mountpoint || '-'}</td>
                  <td className="py-2.5 px-4 text-right">
                    {v.mountpoint && (
                      <button
                        type="button"
                        onClick={() => onOpenPathInFiles(v.mountpoint)}
                        className="text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                      >
                        <FolderOpen className="w-3.5 h-3.5" />
                        在文件管理中打开
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {volumes.length === 0 && (
                <tr><td colSpan={4} className="py-8 text-center text-slate-400">暂无 Docker 数据卷</td></tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 5: NETWORKS */}
      {tab === 'networks' && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="py-2.5 px-4 font-medium">网络名称</th>
                <th className="py-2.5 px-4 font-medium">网络 ID</th>
                <th className="py-2.5 px-4 font-medium">驱动</th>
                <th className="py-2.5 px-4 font-medium">作用域</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {networks.map((n) => (
                <tr key={n.id}>
                  <td className="py-2.5 px-4 font-mono font-medium">{n.name}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-400">{n.id.slice(0, 12)}</td>
                  <td className="py-2.5 px-4 font-mono">{n.driver}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-500">{n.scope}</td>
                </tr>
              ))}
              {networks.length === 0 && (
                <tr><td colSpan={4} className="py-8 text-center text-slate-400">暂无 Docker 网络</td></tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 6: REPOSITORIES */}
      {tab === 'repos' && (
        <RepositoriesPanel
          nodeId={nodeId}
          repos={repos}
          onReload={() => loadAll(nodeId)}
          onFeedback={setFeedback}
        />
      )}

      {/* TAB 7: COMPOSE TEMPLATES (USER-CREATED + BUILT-IN) */}
      {tab === 'templates' && (
        <ComposeTemplatesPanel
          nodeId={nodeId}
          templates={composeTemplates}
          apps={apps}
          onReload={() => loadAll(nodeId)}
          onFeedback={setFeedback}
          onUseTemplate={(name, composeYaml) => {
            setEditingStack({
              id: '',
              name: name.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-|-$/g, '') || 'custom-stack',
              workDir: '',
              composeFile: 'docker-compose.yml',
              composeYaml,
            });
            setTab('compose');
          }}
        />
      )}

      {/* TAB 8: DOCKER DAEMON SETTINGS */}
      {tab === 'settings' && (
        <DockerSettingsPanel
          nodeId={nodeId}
          settings={dockerSettings}
          onChange={setDockerSettings}
          onReload={() => loadAll(nodeId)}
          onFeedback={setFeedback}
        />
      )}

      {/* CREATE CONTAINER MODAL */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateContainer}
            className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">创建新 Docker 容器</h3>
              <button type="button" onClick={() => setShowCreateModal(false)} className="text-slate-400 hover:text-slate-700"><X className="w-4 h-4" /></button>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-slate-500">快捷模板:</span>
              {QUICK_IMAGE_PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() =>
                    setCreateForm({
                      ...createForm,
                      name: p.name,
                      image: p.image,
                      portsText: p.ports,
                      volumesText: p.volumes,
                      envsText: p.envs,
                    })
                  }
                  className="px-2 py-1 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-[11px]"
                >
                  {p.label}
                </button>
              ))}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-500 mb-1">镜像名称 *</label>
                <input
                  required
                  value={createForm.image}
                  onChange={(e) => setCreateForm({ ...createForm, image: e.target.value })}
                  placeholder="nginx:alpine"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-500 mb-1">容器名称</label>
                <input
                  value={createForm.name}
                  onChange={(e) => setCreateForm({ ...createForm, name: e.target.value })}
                  placeholder="留空自动生成"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-500 mb-1">重启策略</label>
                <select
                  value={createForm.restartPolicy}
                  onChange={(e) => setCreateForm({ ...createForm, restartPolicy: e.target.value as CreateFormState['restartPolicy'] })}
                  className="w-full h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                >
                  <option value="unless-stopped">unless-stopped (推荐)</option>
                  <option value="always">always</option>
                  <option value="on-failure">on-failure</option>
                  <option value="no">no</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-500 mb-1">网络模式</label>
                <input
                  value={createForm.network}
                  onChange={(e) => setCreateForm({ ...createForm, network: e.target.value })}
                  placeholder="默认 bridge，可填 host 或自定义网络"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-500 mb-1">端口映射 (每行一条，如 8080:80)</label>
                <textarea
                  rows={3}
                  value={createForm.portsText}
                  onChange={(e) => setCreateForm({ ...createForm, portsText: e.target.value })}
                  placeholder={'8080:80\n127.0.0.1:8443:443'}
                  className="w-full p-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-500 mb-1">目录挂载 (每行一条，宿主机:容器)</label>
                <textarea
                  rows={3}
                  value={createForm.volumesText}
                  onChange={(e) => setCreateForm({ ...createForm, volumesText: e.target.value })}
                  placeholder="/opt/netpulse/data/app:/app/data"
                  className="w-full p-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-500 mb-1">环境变量 (每行 KEY=VALUE)</label>
                <textarea
                  rows={3}
                  value={createForm.envsText}
                  onChange={(e) => setCreateForm({ ...createForm, envsText: e.target.value })}
                  placeholder={'TZ=Asia/Shanghai\nNODE_ENV=production'}
                  className="w-full p-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-500 mb-1">自定义启动命令 (可选)</label>
                <textarea
                  rows={3}
                  value={createForm.command}
                  onChange={(e) => setCreateForm({ ...createForm, command: e.target.value })}
                  placeholder="留空使用镜像默认 CMD"
                  className="w-full p-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                />
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
              <button type="button" onClick={() => setShowCreateModal(false)} className="h-9 px-4 rounded-md border border-slate-200 dark:border-slate-700 text-xs font-medium">
                取消
              </button>
              <button type="submit" disabled={busy} className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium">
                {busy ? '创建中...' : '创建并启动容器'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* CONTAINER LOGS MODAL */}
      {logsTarget && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4">
          <div className="w-full max-w-5xl h-[82vh] rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div className="font-mono text-xs font-semibold">容器日志 · {logsTarget.name}</div>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  value={logsSearch}
                  onChange={(e) => setLogsSearch(e.target.value)}
                  placeholder="过滤关键词..."
                  className="h-7 px-2.5 w-44 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                />
                <select
                  value={logsTail}
                  onChange={(e) => setLogsTail(Number(e.target.value))}
                  className="h-7 px-2 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                >
                  <option value={100}>100 行</option>
                  <option value={200}>200 行</option>
                  <option value={500}>500 行</option>
                  <option value={1000}>1000 行</option>
                </select>
                <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
                  <input type="checkbox" checked={logsAutoRefresh} onChange={(e) => setLogsAutoRefresh(e.target.checked)} />
                  自动刷新 (3s)
                </label>
                <button
                  type="button"
                  onClick={() => void fetchLogs(logsTarget, logsTail)}
                  className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 text-xs hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  立即刷新
                </button>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(filteredLogLines);
                    setLogsCopied(true);
                    window.setTimeout(() => setLogsCopied(false), 1500);
                  }}
                  className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 text-xs inline-flex items-center gap-1 hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  {logsCopied ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                  复制
                </button>
                <button type="button" onClick={() => { setLogsTarget(null); setLogsAutoRefresh(false); }} className="p-1 text-slate-400 hover:text-slate-700">
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>
            <pre className="flex-1 bg-slate-950 text-slate-200 p-4 font-mono text-[11px] leading-relaxed overflow-auto whitespace-pre-wrap">
              {filteredLogLines}
            </pre>
          </div>
        </div>
      )}

      {/* CONTAINER INSPECT MODAL */}
      {inspectTarget && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4">
          <div className="w-full max-w-4xl h-[80vh] rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
              <div className="font-mono text-xs font-semibold">容器详情 Inspect · {inspectTarget.name}</div>
              <div className="flex items-center gap-2">
                <div className="inline-flex rounded border border-slate-200 dark:border-slate-700 p-0.5 text-xs">
                  <button type="button" onClick={() => setInspectMode('summary')} className={`px-2 py-0.5 rounded ${inspectMode === 'summary' ? 'bg-blue-600 text-white' : ''}`}>结构化摘要</button>
                  <button type="button" onClick={() => setInspectMode('json')} className={`px-2 py-0.5 rounded ${inspectMode === 'json' ? 'bg-blue-600 text-white' : ''}`}>原始 JSON</button>
                </div>
                <button type="button" onClick={() => setInspectTarget(null)} className="p-1 text-slate-400 hover:text-slate-700"><X className="w-4 h-4" /></button>
              </div>
            </div>
            <div className="flex-1 overflow-auto p-4 text-xs">
              {!inspectData ? (
                <div className="text-slate-400 py-8 text-center">正在读取 Inspect 元数据...</div>
              ) : inspectMode === 'json' ? (
                <pre className="bg-slate-950 text-slate-200 p-4 rounded-md font-mono text-[11px] overflow-auto">
                  {JSON.stringify(inspectData, null, 2)}
                </pre>
              ) : inspectSummary ? (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <div className="rounded-md border border-slate-200 dark:border-slate-800 p-3">
                      <div className="text-slate-500">网络模式</div>
                      <div className="font-mono font-semibold mt-1">{inspectSummary.networkMode}</div>
                    </div>
                    <div className="rounded-md border border-slate-200 dark:border-slate-800 p-3">
                      <div className="text-slate-500">重启策略</div>
                      <div className="font-mono font-semibold mt-1">{inspectSummary.restartPolicy}</div>
                    </div>
                    <div className="rounded-md border border-slate-200 dark:border-slate-800 p-3">
                      <div className="text-slate-500">网络 IP</div>
                      <div className="font-mono mt-1 space-y-0.5">
                        {inspectSummary.ips.length > 0 ? inspectSummary.ips.map((ip) => <div key={ip}>{ip}</div>) : '-'}
                      </div>
                    </div>
                  </div>
                  <div>
                    <div className="font-semibold mb-1.5">挂载目录 ({inspectSummary.mounts.length})</div>
                    <div className="rounded-md border border-slate-200 dark:border-slate-800 divide-y divide-slate-100 dark:divide-slate-800 font-mono text-[11px]">
                      {inspectSummary.mounts.map((m) => (
                        <div key={m} className="px-3 py-2 flex items-center justify-between gap-2">
                          <span className="truncate">{m}</span>
                          <button
                            type="button"
                            onClick={() => {
                              const src = m.split(' → ')[0]?.trim();
                              if (src) {
                                setInspectTarget(null);
                                onOpenPathInFiles(src);
                              }
                            }}
                            className="text-blue-600 hover:underline shrink-0"
                          >
                            打开目录
                          </button>
                        </div>
                      ))}
                      {inspectSummary.mounts.length === 0 && <div className="px-3 py-3 text-slate-400">无挂载卷</div>}
                    </div>
                  </div>
                  <div>
                    <div className="font-semibold mb-1.5">环境变量 ({inspectSummary.envs.length})</div>
                    <pre className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3 font-mono text-[11px] overflow-x-auto">
                      {inspectSummary.envs.join('\n') || '(无)'}
                    </pre>
                  </div>
                </div>
              ) : null}
            </div>
          </div>
        </div>
      )}

      {/* Modal: Scheduled Container Auto-Update Policy & Results */}
      {showAutoUpdateModal && (() => {
        const displayResults: ContainerAutoUpdateResult[] =
          autoUpdateLive && (autoUpdateLive.running || autoUpdateLive.results.length > 0)
            ? autoUpdateLive.results
            : autoUpdateConfig.lastResults || [];
        const totalTargets = Math.max(autoUpdateLive?.total || 0, displayResults.length, containerStats.autoUpdate);
        const completedCount = autoUpdateLive?.completed || 0;
        const progressPct = autoUpdateRunning
          ? autoUpdateReconnecting
            ? 92
            : totalTargets > 0
              ? Math.min(95, Math.max(8, Math.round((completedCount / totalTargets) * 100)))
              : 20
          : autoUpdateLive?.phase === 'completed' || autoUpdateLive?.phase === 'error'
            ? 100
            : 0;

        const renderModeLabel = (mode?: string) => {
          if (mode === 'compose') return 'Compose';
          if (mode === 'compose-helper') return 'Compose (宿主机)';
          if (mode === 'compose-self') return 'Compose (自更新)';
          if (mode === 'recreate') return 'Recreate';
          if (mode === 'recreate-self') return 'Recreate (自更新)';
          return '-';
        };

        return (
          <div className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-[1px] flex items-center justify-center p-4">
            <div className="w-full max-w-3xl max-h-[88vh] rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl flex flex-col overflow-hidden">
              {/* Modal Header */}
              <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                <div className="flex items-center gap-2.5 min-w-0">
                  <div className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${
                    autoUpdateRunning
                      ? 'bg-blue-50 dark:bg-blue-950/60 text-blue-600 dark:text-blue-400'
                      : 'bg-slate-100 dark:bg-slate-800 text-blue-600 dark:text-blue-400'
                  }`}>
                    {autoUpdateRunning ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Clock className="w-4 h-4" />}
                  </div>
                  <div className="min-w-0">
                    <div className="font-semibold text-sm text-slate-900 dark:text-slate-100">容器自动更新与实时重建</div>
                    <div className="text-[11px] text-slate-500 truncate">
                      Compose 优先重建，面板自身通过独立助手容器防断联重建，独立容器失败自动回滚
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setShowAutoUpdateModal(false)}
                  title={autoUpdateRunning ? '关闭窗口（后台任务将继续运行）' : '关闭'}
                  className="p-1.5 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              {/* Segmented Tabs */}
              <div className="px-5 pt-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2 bg-slate-50/60 dark:bg-slate-950/40">
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => setAutoUpdateModalTab('config')}
                    className={`px-3 py-2 text-xs font-medium border-b-2 -mb-px transition-colors inline-flex items-center gap-1.5 ${
                      autoUpdateModalTab === 'config'
                        ? 'border-blue-600 text-blue-600 dark:text-blue-400'
                        : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                    }`}
                  >
                    <Settings className="w-3.5 h-3.5" />
                    策略配置
                  </button>
                  <button
                    type="button"
                    onClick={() => setAutoUpdateModalTab('logs')}
                    className={`px-3 py-2 text-xs font-medium border-b-2 -mb-px transition-colors inline-flex items-center gap-1.5 ${
                      autoUpdateModalTab === 'logs'
                        ? 'border-blue-600 text-blue-600 dark:text-blue-400'
                        : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                    }`}
                  >
                    <TerminalIcon className="w-3.5 h-3.5" />
                    实时日志与结果
                    {autoUpdateRunning ? (
                      <span className="inline-flex items-center gap-1 ml-0.5 text-[10px] font-medium text-blue-600 dark:text-blue-400">
                        <span className="w-1.5 h-1.5 rounded-full bg-blue-500 animate-ping" />
                        执行中
                      </span>
                    ) : (autoUpdateLive?.logs.length || 0) > 0 ? (
                      <span className="ml-0.5 text-[10px] text-slate-400 tabular-nums">({autoUpdateLive?.logs.length})</span>
                    ) : null}
                  </button>
                </div>
                <div className="text-[11px] text-slate-500 pb-2">
                  已启用自动更新：<span className="font-mono font-medium text-slate-700 dark:text-slate-300">{containerStats.autoUpdate}</span> 个容器
                </div>
              </div>

              {/* Tab 1: Strategy Config */}
              {autoUpdateModalTab === 'config' ? (
                <form onSubmit={(e) => void saveAutoUpdateConfig(e)} className="flex-1 overflow-auto p-5 space-y-4 text-xs">
                  <label className="flex items-center justify-between gap-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 px-3.5 py-3 cursor-pointer">
                    <div>
                      <div className="font-medium text-slate-900 dark:text-slate-100">启用定时自动拉取镜像并重建容器</div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        当前节点已开启自动更新的容器：{containerStats.autoUpdate} 个
                        {autoUpdateDraft.enabled && autoUpdateNextRunAt && ` · 下次执行：${formatAutoUpdateTime(autoUpdateNextRunAt)}`}
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      checked={autoUpdateDraft.enabled}
                      onChange={(e) => setAutoUpdateDraft((prev) => ({ ...prev, enabled: e.target.checked }))}
                      className="w-4 h-4 accent-blue-600"
                    />
                  </label>

                  <div className="space-y-2">
                    <label className="block font-medium text-slate-700 dark:text-slate-300">
                      Cron 表达式 <span className="font-normal text-slate-400">(5 段标准格式，按服务器 UTC 时间调度)</span>
                    </label>
                    <input
                      value={autoUpdateDraft.cronExpression}
                      onChange={(e) => setAutoUpdateDraft((prev) => ({ ...prev, cronExpression: e.target.value }))}
                      placeholder="0 4 * * *"
                      className="w-full h-9 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs focus:outline-none focus:border-blue-500"
                    />
                    <div className="flex flex-wrap gap-1.5">
                      {AUTO_UPDATE_CRON_PRESETS.map((preset) => (
                        <button
                          key={preset.expr}
                          type="button"
                          onClick={() => setAutoUpdateDraft((prev) => ({ ...prev, cronExpression: preset.expr }))}
                          className={`px-2 py-1 rounded border text-[11px] transition-colors ${
                            autoUpdateDraft.cronExpression.trim() === preset.expr
                              ? 'border-blue-400 bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300'
                              : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800'
                          }`}
                        >
                          {preset.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <label className="flex items-start gap-2.5 rounded-lg border border-slate-200 dark:border-slate-800 p-3 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={autoUpdateDraft.onlyIfChanged}
                        onChange={(e) => setAutoUpdateDraft((prev) => ({ ...prev, onlyIfChanged: e.target.checked }))}
                        className="mt-0.5 w-3.5 h-3.5 accent-blue-600"
                      />
                      <div>
                        <div className="font-medium text-slate-900 dark:text-slate-100">仅在镜像变化时重建</div>
                        <div className="text-[11px] text-slate-500 mt-0.5">拉取后比对镜像 ID，未变化则跳过重建，避免无意义中断</div>
                      </div>
                    </label>
                    <label className="flex items-start gap-2.5 rounded-lg border border-slate-200 dark:border-slate-800 p-3 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={autoUpdateDraft.cleanupOld}
                        onChange={(e) => setAutoUpdateDraft((prev) => ({ ...prev, cleanupOld: e.target.checked }))}
                        className="mt-0.5 w-3.5 h-3.5 accent-blue-600"
                      />
                      <div>
                        <div className="font-medium text-slate-900 dark:text-slate-100">重建后清理旧镜像</div>
                        <div className="text-[11px] text-slate-500 mt-0.5">容器替换成功后尝试移除被替换的旧镜像（被其他容器引用时自动保留）</div>
                      </div>
                    </label>
                  </div>

                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
                    <div className="px-3.5 py-2 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                      <span className="font-medium text-slate-700 dark:text-slate-300">最近一次执行摘要</span>
                      <div className="flex items-center gap-2">
                        <span className="text-[11px] text-slate-500">
                          {autoUpdateConfig.lastRunAt ? `${formatAutoUpdateTime(autoUpdateConfig.lastRunAt)} · ${autoUpdateConfig.lastSummary || autoUpdateConfig.lastStatus}` : '尚未执行'}
                        </span>
                        <button
                          type="button"
                          onClick={() => setAutoUpdateModalTab('logs')}
                          className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline font-medium"
                        >
                          查看日志明细
                        </button>
                      </div>
                    </div>
                    {(autoUpdateConfig.lastResults || []).length > 0 ? (
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-[11px]">
                          <thead className="text-slate-500 border-b border-slate-100 dark:border-slate-800">
                            <tr>
                              <th className="py-2 px-3 font-medium">容器</th>
                              <th className="py-2 px-3 font-medium">方式</th>
                              <th className="py-2 px-3 font-medium">状态</th>
                              <th className="py-2 px-3 font-medium">镜像变化</th>
                              <th className="py-2 px-3 font-medium">说明</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                            {(autoUpdateConfig.lastResults || []).map((item) => {
                              const badgeClass =
                                item.status === 'updated'
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : item.status === 'error'
                                    ? 'text-red-600 dark:text-red-400'
                                    : item.status === 'skipped'
                                      ? 'text-amber-600 dark:text-amber-400'
                                      : 'text-slate-500';
                              const statusLabel =
                                item.status === 'updated'
                                  ? '已重建更新'
                                  : item.status === 'up_to_date'
                                    ? '已是最新'
                                    : item.status === 'skipped'
                                      ? '已跳过'
                                      : '失败';
                              return (
                                <tr key={`${item.id}-${item.name}`}>
                                  <td className="py-2 px-3 font-mono font-medium whitespace-nowrap">{item.name}</td>
                                  <td className="py-2 px-3 font-mono text-slate-500 whitespace-nowrap">{renderModeLabel(item.mode)}</td>
                                  <td className={`py-2 px-3 font-medium whitespace-nowrap ${badgeClass}`}>{statusLabel}</td>
                                  <td className="py-2 px-3 font-mono text-slate-500 whitespace-nowrap">
                                    {item.oldImageId || item.newImageId ? `${item.oldImageId || '?'} → ${item.newImageId || '?'}` : '-'}
                                  </td>
                                  <td className="py-2 px-3 text-slate-600 dark:text-slate-300">{item.message}</td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <div className="px-3.5 py-5 text-center text-slate-400 text-[11px]">
                        暂无自动更新执行明细。开启目标容器的「自动更新」后，点击下方「立即拉取并重建」即可实时查看日志与重建进度。
                      </div>
                    )}
                  </div>

                  <div className="pt-2 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                    <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-500 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={forceRebuildNext}
                        onChange={(e) => setForceRebuildNext(e.target.checked)}
                        className="w-3.5 h-3.5 accent-blue-600"
                      />
                      本次立即执行时忽略镜像未变化检查（强制重建）
                    </label>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={autoUpdateRunning || containerStats.autoUpdate === 0}
                        onClick={() => void runCheckUpdates({ forceRebuild: forceRebuildNext })}
                        className="h-8 px-3 rounded-md border border-blue-200 dark:border-blue-800 bg-blue-50 dark:bg-blue-950/40 hover:bg-blue-100/80 dark:hover:bg-blue-950/70 text-blue-700 dark:text-blue-300 font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                      >
                        {autoUpdateRunning ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <ArrowUpCircle className="w-3.5 h-3.5" />}
                        {autoUpdateRunning ? '正在执行...' : '立即拉取并重建'}
                      </button>
                      <button
                        type="submit"
                        disabled={autoUpdateSaving}
                        className="h-8 px-3.5 rounded-md bg-blue-600 hover:bg-blue-700 text-white font-medium disabled:opacity-50"
                      >
                        {autoUpdateSaving ? '保存中...' : '保存策略'}
                      </button>
                    </div>
                  </div>
                </form>
              ) : (
                /* Tab 2: Live Logs & Results */
                <div className="flex-1 overflow-auto p-5 space-y-4 text-xs">
                  {/* Live Progress / Status Banner */}
                  <div
                    className={`rounded-lg border px-4 py-3 space-y-2 ${
                      autoUpdateReconnecting
                        ? 'border-amber-200 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/30'
                        : autoUpdateRunning
                          ? 'border-blue-200 dark:border-blue-900/60 bg-blue-50/70 dark:bg-blue-950/30'
                          : autoUpdateLive?.phase === 'error'
                            ? 'border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30'
                            : autoUpdateLive?.phase === 'completed'
                              ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/30'
                              : 'border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        {autoUpdateReconnecting ? (
                          <RefreshCw className="w-4 h-4 text-amber-600 dark:text-amber-400 animate-spin shrink-0" />
                        ) : autoUpdateRunning ? (
                          <RefreshCw className="w-4 h-4 text-blue-600 dark:text-blue-400 animate-spin shrink-0" />
                        ) : autoUpdateLive?.phase === 'error' ? (
                          <AlertTriangle className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0" />
                        ) : autoUpdateLive?.phase === 'completed' ? (
                          <Check className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                        ) : (
                          <Clock className="w-4 h-4 text-slate-400 shrink-0" />
                        )}
                        <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                          {autoUpdateReconnecting
                            ? 'NetPulse 自身正在通过独立助手容器重建重启，自动检测恢复中...'
                            : autoUpdateRunning
                              ? `正在拉取镜像并重建容器${autoUpdateLive?.currentTarget ? `（当前：${autoUpdateLive.currentTarget}）` : '...'}`
                              : autoUpdateLive?.message || (autoUpdateConfig.lastSummary ? `上次执行：${autoUpdateConfig.lastSummary}` : '等待触发自动更新任务')}
                        </div>
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 shrink-0 tabular-nums">
                        {autoUpdateRunning || autoUpdateReconnecting
                          ? `进度 ${completedCount}/${totalTargets} · 已耗时 ${autoUpdateElapsedSec}s`
                          : autoUpdateLive?.finishedAt
                            ? formatAutoUpdateTime(autoUpdateLive.finishedAt)
                            : autoUpdateConfig.lastRunAt
                              ? formatAutoUpdateTime(autoUpdateConfig.lastRunAt)
                              : ''}
                      </div>
                    </div>
                    {(autoUpdateRunning || autoUpdateReconnecting || progressPct > 0) && (
                      <div className="w-full h-1.5 rounded-full bg-slate-200/80 dark:bg-slate-800 overflow-hidden">
                        <div
                          className={`h-full transition-all duration-300 ${
                            autoUpdateReconnecting
                              ? 'bg-amber-500 animate-pulse'
                              : autoUpdateRunning
                                ? 'bg-blue-600'
                                : autoUpdateLive?.phase === 'error'
                                  ? 'bg-red-500'
                                  : 'bg-emerald-500'
                          }`}
                          style={{ width: `${progressPct}%` }}
                        />
                      </div>
                    )}
                  </div>

                  {/* Live Terminal Log Console */}
                  <div className="rounded-lg border border-slate-800 bg-slate-950 overflow-hidden">
                    <div className="px-3.5 py-2 border-b border-slate-800 flex items-center justify-between gap-2 bg-slate-900/80">
                      <div className="flex items-center gap-2 text-[11px] text-slate-300 font-medium">
                        <TerminalIcon className="w-3.5 h-3.5 text-sky-400" />
                        <span>实时执行日志</span>
                        {autoUpdateRunning && (
                          <span className="inline-flex items-center gap-1 text-[10px] text-sky-400 font-mono">
                            <span className="w-1.5 h-1.5 rounded-full bg-sky-400 animate-pulse" />
                            LIVE
                          </span>
                        )}
                        <span className="text-[10px] text-slate-500 font-mono tabular-nums">
                          {(autoUpdateLive?.logs || []).length} 行
                        </span>
                      </div>
                      <button
                        type="button"
                        disabled={(autoUpdateLive?.logs || []).length === 0}
                        onClick={() => void copyAutoUpdateLogs()}
                        className="h-6 px-2 rounded border border-slate-700 bg-slate-800/80 hover:bg-slate-700 text-[11px] text-slate-200 inline-flex items-center gap-1 disabled:opacity-40"
                      >
                        {autoUpdateLogsCopied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                        {autoUpdateLogsCopied ? '已复制' : '复制日志'}
                      </button>
                    </div>
                    <div className="h-56 overflow-y-auto p-3 font-mono text-[11px] leading-5 space-y-0.5">
                      {(autoUpdateLive?.logs || []).length > 0 ? (
                        (autoUpdateLive?.logs || []).map((line, idx) => {
                          const isErr = /失败|错误|异常|超时|error|fail/i.test(line);
                          const isOk = /运行正常|已恢复|更新完成|已启动|已是最新/.test(line);
                          const isWarn = /回滚|自更新|助手|断开|重启|警告/.test(line);
                          const isStep = /开始处理|正在拉取|正在执行|正在校验|检测到镜像变更|开始容器自动更新/.test(line);
                          const cls = isErr
                            ? 'text-rose-400'
                            : isOk
                              ? 'text-emerald-400'
                              : isWarn
                                ? 'text-amber-300'
                                : isStep
                                  ? 'text-sky-300'
                                  : 'text-slate-300';
                          return (
                            <div key={idx} className={`whitespace-pre-wrap break-all ${cls}`}>
                              {line}
                            </div>
                          );
                        })
                      ) : (
                        <div className="h-full flex items-center justify-center text-slate-500">
                          暂无实时日志。点击下方「立即拉取并重建」后将实时输出镜像拉取、比对与容器重启日志。
                        </div>
                      )}
                      <div ref={autoUpdateLogEndRef} />
                    </div>
                  </div>

                  {/* Per-Container Live Results Table */}
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
                    <div className="px-3.5 py-2 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
                      <span className="font-medium text-slate-700 dark:text-slate-300">容器执行明细</span>
                      <span className="text-[11px] text-slate-500 tabular-nums">{displayResults.length} 项</span>
                    </div>
                    {displayResults.length > 0 ? (
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-[11px]">
                          <thead className="text-slate-500 border-b border-slate-100 dark:border-slate-800">
                            <tr>
                              <th className="py-2 px-3 font-medium">容器</th>
                              <th className="py-2 px-3 font-medium">方式</th>
                              <th className="py-2 px-3 font-medium">状态</th>
                              <th className="py-2 px-3 font-medium">镜像变化</th>
                              <th className="py-2 px-3 font-medium">说明</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                            {displayResults.map((item) => {
                              const badgeClass =
                                item.status === 'updated'
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : item.status === 'error'
                                    ? 'text-red-600 dark:text-red-400'
                                    : item.status === 'skipped'
                                      ? 'text-amber-600 dark:text-amber-400'
                                      : 'text-slate-500';
                              const statusLabel =
                                item.status === 'updated'
                                  ? '已重建更新'
                                  : item.status === 'up_to_date'
                                    ? '已是最新'
                                    : item.status === 'skipped'
                                      ? '已跳过'
                                      : '失败';
                              return (
                                <tr key={`${item.id}-${item.name}`}>
                                  <td className="py-2 px-3 font-mono font-medium whitespace-nowrap">{item.name}</td>
                                  <td className="py-2 px-3 font-mono text-slate-500 whitespace-nowrap">{renderModeLabel(item.mode)}</td>
                                  <td className={`py-2 px-3 font-medium whitespace-nowrap ${badgeClass}`}>{statusLabel}</td>
                                  <td className="py-2 px-3 font-mono text-slate-500 whitespace-nowrap">
                                    {item.oldImageId || item.newImageId ? `${item.oldImageId || '?'} → ${item.newImageId || '?'}` : '-'}
                                  </td>
                                  <td className="py-2 px-3 text-slate-600 dark:text-slate-300">{item.message}</td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <div className="px-3.5 py-4 text-center text-slate-400 text-[11px]">
                        {autoUpdateRunning ? '正在拉取镜像并等待首个容器执行结果...' : '暂无执行记录'}
                      </div>
                    )}
                  </div>

                  {/* Footer Controls */}
                  <div className="pt-2 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                    {autoUpdateRunning || autoUpdateReconnecting ? (
                      <>
                        <span className="text-[11px] text-slate-500">
                          更新任务在服务端独立运行，关闭此窗口不会中断执行，随时可重新打开查看日志。
                        </span>
                        <button
                          type="button"
                          onClick={() => setShowAutoUpdateModal(false)}
                          className="h-8 px-3.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 font-medium"
                        >
                          后台运行（关闭窗口）
                        </button>
                      </>
                    ) : (
                      <>
                        <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-500 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={forceRebuildNext}
                            onChange={(e) => setForceRebuildNext(e.target.checked)}
                            className="w-3.5 h-3.5 accent-blue-600"
                          />
                          强制重建（忽略镜像未变化检查）
                        </label>
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            disabled={containerStats.autoUpdate === 0}
                            onClick={() => void runCheckUpdates({ forceRebuild: forceRebuildNext })}
                            className="h-8 px-3 rounded-md border border-blue-200 dark:border-blue-800 bg-blue-50 dark:bg-blue-950/40 hover:bg-blue-100/80 dark:hover:bg-blue-950/70 text-blue-700 dark:text-blue-300 font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                          >
                            <ArrowUpCircle className="w-3.5 h-3.5" />
                            再次拉取并重建
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              void loadAll(nodeId);
                              setShowAutoUpdateModal(false);
                            }}
                            className="h-8 px-3.5 rounded-md bg-blue-600 hover:bg-blue-700 text-white font-medium"
                          >
                            刷新并关闭
                          </button>
                        </div>
                      </>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        );
      })()}

      {/* Auto-Detect Existing Compose Stacks Modal */}
      {showDetectModal && (
        <div
          className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4"
          onClick={() => setShowDetectModal(false)}
        >
          <div
            className="w-full max-w-2xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden text-xs"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold flex items-center gap-1.5">
                <span>自动检测已有 Compose 项目</span>
                <HelpTip text="通过读取当前节点 Docker 容器的 com.docker.compose.* 标签自动发现正在运行或已停止的 Compose 编排（包括 NetPulse 自身）。若显示“文件不可读”，说明 NetPulse 容器尚未挂载宿主机该目录，请检查 docker-compose.yml 的 volumes 挂载。" />
              </h3>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={detectingStacks}
                  onClick={() => void handleDetectStacks()}
                  className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                >
                  <RefreshCw className={`w-3 h-3 ${detectingStacks ? 'animate-spin' : ''}`} />
                  重新扫描
                </button>
                <button type="button" onClick={() => setShowDetectModal(false)} className="text-slate-400 hover:text-slate-700">
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            <div className="p-4 space-y-3 max-h-[70vh] overflow-y-auto">
              {detectError && (
                <div className="rounded-md border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-3 py-2 text-red-700 dark:text-red-300">
                  {detectError}
                </div>
              )}

              {detectingStacks ? (
                <div className="py-10 text-center text-slate-400">正在扫描容器 Compose 标签...</div>
              ) : detectedStacks.length === 0 ? (
                <div className="py-10 text-center text-slate-400">
                  未检测到带 Compose 标签的容器，你也可以点击「导入已有文件」手动选择 docker-compose.yml。
                </div>
              ) : (
                <div className="divide-y divide-slate-100 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                  {detectedStacks.map((d) => (
                    <div key={`${d.name}|${d.workDir}`} className="p-3.5 flex flex-wrap items-start justify-between gap-3 hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                      <div className="space-y-1 min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{d.name}</span>
                          {d.isSelf && (
                            <span className="px-1.5 py-0.5 rounded bg-blue-50 dark:bg-blue-950/60 border border-blue-200 dark:border-blue-800 text-blue-700 dark:text-blue-300 text-[10px] font-medium">
                              当前面板 NetPulse
                            </span>
                          )}
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${
                            d.status === 'running'
                              ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300'
                              : d.status === 'partial'
                              ? 'bg-amber-50 dark:bg-amber-950/50 text-amber-700 dark:text-amber-300'
                              : 'bg-slate-100 dark:bg-slate-800 text-slate-500'
                          }`}>
                            {d.status === 'running' ? `运行中 ${d.running}/${d.total}` : d.status === 'partial' ? `部分运行 ${d.running}/${d.total}` : `已停止 0/${d.total}`}
                          </span>
                          {d.imported && (
                            <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-500 text-[10px]">
                              已在列表中
                            </span>
                          )}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 break-all">
                          目录：{d.workDir}
                        </div>
                        <div className="font-mono text-[11px] text-slate-400 break-all">
                          文件：{d.composeFile}
                          {!d.readable && (
                            <span className="ml-2 text-amber-600 dark:text-amber-400 font-sans">
                              （当前容器无法读取此路径，请确认宿主机目录已挂载）
                            </span>
                          )}
                        </div>
                        {d.services.length > 0 && (
                          <div className="text-[11px] text-slate-400">
                            服务：{d.services.join(', ')}
                          </div>
                        )}
                      </div>
                      <div className="shrink-0">
                        <button
                          type="button"
                          disabled={busy || !d.readable}
                          onClick={() => void handleImportStack({ name: d.name, workDir: d.workDir, composeFile: d.composeFile })}
                          className={`h-8 px-3 rounded-md text-xs font-medium inline-flex items-center gap-1 disabled:opacity-50 ${
                            d.imported
                              ? 'border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200'
                              : 'bg-blue-600 hover:bg-blue-700 text-white'
                          }`}
                        >
                          {d.imported ? '重新同步' : '一键导入'}
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="px-4 py-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
              <span>提示：导入只读取并登记配置文件，不会重启或改动正在运行的容器。</span>
              <button
                type="button"
                onClick={() => setShowDetectModal(false)}
                className="h-7 px-3 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
              >
                关闭
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Confirm Risky Compose Stack Action Modal */}
      {confirmStackAction && (
        <div
          className="fixed inset-0 z-[70] bg-slate-950/60 flex items-center justify-center p-4"
          onClick={() => setConfirmStackAction(null)}
        >
          <div
            className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden text-xs"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0" />
              <h4 className="font-semibold text-sm">
                {confirmStackAction.action === 'rebuild' && '确认重新构建 Compose 编排'}
                {confirmStackAction.action === 'down' && '确认停止 Compose 编排'}
                {confirmStackAction.action === 'delete' && '确认停止并删除编排'}
                {confirmStackAction.action === 'unregister' && '确认仅从面板移除记录'}
              </h4>
            </div>
            <div className="p-4 space-y-2 text-slate-600 dark:text-slate-300 leading-relaxed">
              <p>
                目标编排：<strong className="font-mono text-slate-900 dark:text-white">{confirmStackAction.stack.name}</strong>
              </p>
              {confirmStackAction.action === 'rebuild' && (
                <p>
                  将执行 <code className="font-mono">docker compose up -d --build --remove-orphans</code>。由于这是当前正在运行的 NetPulse 面板，重建过程中页面会短暂断开几秒，容器启动后刷新即可恢复。
                </p>
              )}
              {confirmStackAction.action === 'down' && (
                <p className="text-amber-700 dark:text-amber-300">
                  警告：停止当前 NetPulse 面板后，你将无法通过浏览器访问后台，需要通过 SSH 手动执行 docker compose up -d 恢复。
                </p>
              )}
              {confirmStackAction.action === 'delete' && (
                <p className="text-red-600 dark:text-red-400">
                  此操作会先执行 <code className="font-mono">docker compose down</code> 停止并移除容器，再删除面板记录。如果只想取消纳管而不停服务，请选择「仅移除」。
                </p>
              )}
              {confirmStackAction.action === 'unregister' && (
                <p>
                  只会将此编排从 NetPulse 列表移除，<strong>不会</strong>停止运行中的容器，也<strong>不会</strong>删除宿主机上的 docker-compose.yml 文件。
                </p>
              )}
            </div>
            <div className="px-4 py-3 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmStackAction(null)}
                className="h-8 px-3 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
              >
                取消
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  const target = confirmStackAction;
                  setConfirmStackAction(null);
                  void runStackAction(target.stack, target.action);
                }}
                className={`h-8 px-3.5 rounded text-white font-medium inline-flex items-center gap-1 ${
                  confirmStackAction.action === 'delete' || confirmStackAction.action === 'down'
                    ? 'bg-red-600 hover:bg-red-700'
                    : 'bg-blue-600 hover:bg-blue-700'
                }`}
              >
                {confirmStackAction.action === 'rebuild' && <Hammer className="w-3.5 h-3.5" />}
                确认执行
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Reusable Directory / Compose File Picker */}
      <DirPickerModal
        open={dirPickerMode !== null}
        nodeId={nodeId}
        mode={dirPickerMode === 'import-file' ? 'compose-file' : 'dir'}
        initialPath={
          dirPickerMode === 'stack-workdir'
            ? editingStack?.workDir || '/opt/netpulse/data/stacks'
            : '/opt/netpulse'
        }
        onClose={() => setDirPickerMode(null)}
        onSelectDir={(dirPath) => {
          if (dirPickerMode === 'stack-workdir') {
            setEditingStack((prev) => (prev ? { ...prev, workDir: dirPath } : prev));
          } else if (dirPickerMode === 'import-file') {
            const base = dirPath.replace(/\/+$/, '').split('/').filter(Boolean).pop() || 'imported-stack';
            const cleanName = base.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '') || 'imported-stack';
            void handleImportStack({ name: cleanName, workDir: dirPath });
          }
        }}
        onSelectFile={handleImportPickedFile}
      />
    </div>
  );
};
