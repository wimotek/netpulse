import React, { useEffect, useRef, useState, useCallback, useMemo } from 'react';
import {
  Terminal as TerminalIcon,
  Plus,
  Trash2,
  Plug,
  Monitor,
  Zap,
  Send,
  X,
  KeyRound,
  Pencil,
  Activity,
  Upload,
  Sparkles,
  Copy,
  Check,
  Search,
  Loader2,
  CloudDownload,
  FileKey2,
} from 'lucide-react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { apiRequest } from '../lib/api';
import type {
  CloudHost,
  DockerExecRequest,
  QuickCommandItem,
  SshKeyItem,
  SshProfile,
  SshTestResult,
  TerminalSession,
} from '../types';
import { FloatingNotice } from './FloatingNotice';
import { SshHostModal } from './SshHostModal';

const QUICK_CMDS_KEY = 'netpulse_quick_commands_v1';

const DEFAULT_QUICK_COMMANDS: QuickCommandItem[] = [
  { id: 'qc-docker-ps', name: '查看运行容器', category: 'Docker', command: 'docker ps --format "table {{.Names}}\\t{{.Status}}\\t{{.Ports}}"', autoEnter: true },
  { id: 'qc-docker-stats', name: '容器资源占用', category: 'Docker', command: 'docker stats --no-stream', autoEnter: true },
  { id: 'qc-docker-df', name: 'Docker 磁盘占用', category: 'Docker', command: 'docker system df', autoEnter: true },
  { id: 'qc-disk', name: '磁盘空间检查', category: '系统', command: 'df -h', autoEnter: true },
  { id: 'qc-mem', name: '内存与 Swap', category: '系统', command: 'free -h', autoEnter: true },
  { id: 'qc-ports', name: '监听端口检查', category: '网络', command: 'ss -tulpn', autoEnter: true },
  { id: 'qc-or-test', name: '校验 OpenResty', category: '网关', command: 'docker exec netpulse-openresty openresty -t', autoEnter: true },
  { id: 'qc-journal', name: 'NetPulse 服务日志', category: '系统', command: 'journalctl -u netpulse -n 60 --no-pager', autoEnter: true },
];

function loadQuickCommands(): QuickCommandItem[] {
  try {
    const raw = window.localStorage.getItem(QUICK_CMDS_KEY);
    if (!raw) return DEFAULT_QUICK_COMMANDS;
    const parsed = JSON.parse(raw) as QuickCommandItem[];
    return Array.isArray(parsed) && parsed.length > 0 ? parsed : DEFAULT_QUICK_COMMANDS;
  } catch {
    return DEFAULT_QUICK_COMMANDS;
  }
}

function stripKeyExt(filename: string): string {
  return filename.replace(/\.(pem|key|ppk|cer|crt|txt|priv)$/i, '').trim() || filename;
}

interface TerminalViewProps {
  pendingDockerExec?: DockerExecRequest | null;
  onConsumeDockerExec?: () => void;
  onProfilesChanged?: () => void;
  compact?: boolean;
}

export const TerminalView: React.FC<TerminalViewProps> = ({
  pendingDockerExec,
  onConsumeDockerExec,
  onProfilesChanged,
  compact = false,
}) => {
  const [profiles, setProfiles] = useState<SshProfile[]>([]);
  const [sshKeys, setSshKeys] = useState<SshKeyItem[]>([]);
  const [cloudHosts, setCloudHosts] = useState<CloudHost[]>([]);
  const [sessions, setSessions] = useState<TerminalSession[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string>('');
  const [statusMsg, setStatusMsg] = useState('');
  const [leftTab, setLeftTab] = useState<'commands' | 'hosts' | 'keys'>('hosts');
  const [quickCommands, setQuickCommands] = useState<QuickCommandItem[]>(() => loadQuickCommands());
  const [showAddCmd, setShowAddCmd] = useState(false);
  const [cmdDraft, setCmdDraft] = useState({ name: '', category: '自定义', command: '', autoEnter: true });

  // SSH Host management state
  const [hostSearch, setHostSearch] = useState('');
  const [hostModalOpen, setHostModalOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<SshProfile | null>(null);
  const [testingProfileId, setTestingProfileId] = useState<string>('');
  const [confirmDeleteProfileId, setConfirmDeleteProfileId] = useState<string>('');
  const [showCloudImport, setShowCloudImport] = useState(false);

  // SSH Key Vault panel state
  const [keyActionPanel, setKeyActionPanel] = useState<'none' | 'import' | 'generate'>('none');
  const [importKeyName, setImportKeyName] = useState('');
  const [importKeyText, setImportKeyText] = useState('');
  const [importKeyFile, setImportKeyFile] = useState('');
  const [importKeyPassphrase, setImportKeyPassphrase] = useState('');
  const [importKeyRemark, setImportKeyRemark] = useState('');
  const [genKeyName, setGenKeyName] = useState('');
  const [genKeyType, setGenKeyType] = useState<'ed25519' | 'rsa'>('ed25519');
  const [genKeyRemark, setGenKeyRemark] = useState('');
  const [keySubmitting, setKeySubmitting] = useState(false);
  const [copiedId, setCopiedId] = useState('');
  const [confirmDeleteKeyId, setConfirmDeleteKeyId] = useState<string>('');
  const keyFileInputRef = useRef<HTMLInputElement | null>(null);

  const termContainerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  const loadData = useCallback(async () => {
    const [pRes, kRes, sRes] = await Promise.all([
      apiRequest<{ profiles?: SshProfile[] } | SshProfile[]>('/api/terminal/profiles').catch(() => ({ profiles: [] })),
      apiRequest<{ keys?: SshKeyItem[] } | SshKeyItem[]>('/api/terminal/keys').catch(() => ({ keys: [] })),
      apiRequest<{ sessions?: TerminalSession[] } | TerminalSession[]>('/api/terminal/sessions').catch(() => ({ sessions: [] })),
    ]);
    const pList = Array.isArray(pRes) ? pRes : pRes.profiles || [];
    const kList = Array.isArray(kRes) ? kRes : kRes.keys || [];
    const sList = Array.isArray(sRes) ? sRes : sRes.sessions || [];
    setProfiles(pList);
    setSshKeys(kList);
    setSessions(sList);
  }, []);

  const loadCloudHosts = useCallback(async () => {
    const res = await apiRequest<{ hosts?: CloudHost[] } | CloudHost[]>('/api/cloud/hosts').catch(() => ({ hosts: [] }));
    const list = Array.isArray(res) ? res : res.hosts || [];
    setCloudHosts(list);
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  // Auto-open Docker Exec session when launched from ContainersView
  useEffect(() => {
    if (!pendingDockerExec) return;
    const launch = async () => {
      try {
        const res = await apiRequest<{ session?: TerminalSession; id?: string }>('/api/terminal/sessions', {
          method: 'POST',
          body: JSON.stringify({
            mode: 'docker',
            nodeId: pendingDockerExec.nodeId,
            containerId: pendingDockerExec.containerId,
            containerName: pendingDockerExec.containerName,
            title: `docker:${pendingDockerExec.containerName}`,
          }),
        });
        const sid = res.session?.id || res.id || '';
        await loadData();
        if (sid) setActiveSessionId(sid);
      } catch (err) {
        setStatusMsg(err instanceof Error ? err.message : '打开容器终端失败');
      } finally {
        onConsumeDockerExec?.();
      }
    };
    void launch();
  }, [pendingDockerExec, onConsumeDockerExec, loadData]);

  useEffect(() => {
    if (!activeSessionId || !termContainerRef.current) return;

    const term = new Terminal({
      cursorBlink: true,
      fontFamily: "'IBM Plex Mono', monospace",
      fontSize: 13,
      theme: {
        background: '#090D16',
        foreground: '#E2E8F0',
        cursor: '#3B82F6',
      },
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(termContainerRef.current);
    fitAddon.fit();
    termRef.current = term;

    let closed = false;

    const connectWs = async () => {
      try {
        const ticketRes = await apiRequest<{ ticket?: string }>('/api/terminal/ws-ticket', {
          method: 'POST',
          body: JSON.stringify({ sessionId: activeSessionId }),
        });
        if (closed) return;
        const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const ticketQuery = ticketRes.ticket ? `&ticket=${encodeURIComponent(ticketRes.ticket)}` : '';
        const wsUrl = `${proto}//${window.location.host}/ws/terminal?sessionId=${encodeURIComponent(activeSessionId)}${ticketQuery}`;
        const ws = new WebSocket(wsUrl);
        wsRef.current = ws;

        ws.onopen = () => {
          term.writeln('\x1b[32m[NetPulse] 已连接持久化终端会话\x1b[0m');
          ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
        };
        ws.onmessage = (evt) => {
          try {
            const msg = JSON.parse(String(evt.data)) as { type?: string; data?: string };
            if (msg.data) term.write(msg.data);
          } catch {
            term.write(String(evt.data));
          }
        };
        ws.onclose = () => {
          if (!closed) term.writeln('\r\n\x1b[33m[NetPulse] 终端连接已关闭\x1b[0m');
        };
        ws.onerror = () => {
          if (!closed) term.writeln('\r\n\x1b[31m[NetPulse] WebSocket 连接异常\x1b[0m');
        };

        term.onData((data) => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'input', data }));
          }
        });
      } catch (err) {
        term.writeln(`\x1b[31m[NetPulse] 无法建立终端通道: ${err instanceof Error ? err.message : '未知错误'}\x1b[0m`);
      }
    };

    void connectWs();

    const onResize = () => {
      fitAddon.fit();
      if (wsRef.current?.readyState === WebSocket.OPEN) {
        wsRef.current.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
      }
    };
    window.addEventListener('resize', onResize);

    return () => {
      closed = true;
      window.removeEventListener('resize', onResize);
      wsRef.current?.close();
      term.dispose();
    };
  }, [activeSessionId]);

  const sendQuickCommand = (item: QuickCommandItem) => {
    const payload = item.autoEnter ? `${item.command}\n` : item.command;
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ type: 'input', data: payload }));
      termRef.current?.focus();
    } else {
      setStatusMsg('请先打开或选中一个终端会话后再执行快捷命令');
    }
  };

  const persistQuickCommands = (next: QuickCommandItem[]) => {
    setQuickCommands(next);
    try {
      window.localStorage.setItem(QUICK_CMDS_KEY, JSON.stringify(next));
    } catch {
      // ignore storage quota errors
    }
  };

  const handleAddQuickCommand = (e: React.FormEvent) => {
    e.preventDefault();
    if (!cmdDraft.name.trim() || !cmdDraft.command.trim()) return;
    persistQuickCommands([
      ...quickCommands,
      {
        id: `qc-${Date.now()}`,
        name: cmdDraft.name.trim(),
        category: cmdDraft.category.trim() || '自定义',
        command: cmdDraft.command.trim(),
        autoEnter: cmdDraft.autoEnter,
      },
    ]);
    setCmdDraft({ name: '', category: '自定义', command: '', autoEnter: true });
    setShowAddCmd(false);
  };

  const createLocalSession = async () => {
    try {
      const res = await apiRequest<{ session?: TerminalSession; id?: string }>('/api/terminal/sessions', {
        method: 'POST',
        body: JSON.stringify({ mode: 'local', title: '本机 Shell' }),
      });
      const sid = res.session?.id || res.id || '';
      await loadData();
      if (sid) setActiveSessionId(sid);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : '创建本机终端失败');
    }
  };

  const openSshSession = async (profile: SshProfile) => {
    try {
      const res = await apiRequest<{ session?: TerminalSession; id?: string }>('/api/terminal/sessions', {
        method: 'POST',
        body: JSON.stringify({ mode: 'ssh', profileId: profile.id, title: profile.name }),
      });
      const sid = res.session?.id || res.id || '';
      await loadData();
      if (sid) setActiveSessionId(sid);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : '连接 SSH 失败');
    }
  };

  const handleTestSavedProfile = async (profile: SshProfile) => {
    setTestingProfileId(profile.id);
    try {
      const res = await apiRequest<SshTestResult>(`/api/terminal/profiles/${encodeURIComponent(profile.id)}/test`, {
        method: 'POST',
        body: '{}',
      });
      if (res.ok) {
        setStatusMsg(`${profile.name} 连接正常${res.latencyMs ? ` (${res.latencyMs}ms)` : ''}${res.summary ? ` · ${res.summary}` : ''}`);
      } else {
        setStatusMsg(`${profile.name} 连接失败：${res.error || '未知错误'}`);
      }
    } catch (err) {
      setStatusMsg(`${profile.name} 测试失败：${err instanceof Error ? err.message : '请求异常'}`);
    } finally {
      setTestingProfileId('');
    }
  };

  const handleDeleteProfile = async (id: string) => {
    try {
      await apiRequest(`/api/terminal/profiles/${encodeURIComponent(id)}`, { method: 'DELETE' });
      setConfirmDeleteProfileId('');
      setStatusMsg('SSH 主机已删除');
      await loadData();
      onProfilesChanged?.();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : '删除 SSH 主机失败');
    }
  };

  const handleImportCloudHost = async (host: CloudHost) => {
    try {
      const res = await apiRequest<{ profile: SshProfile; existed?: boolean }>(
        `/api/terminal/profiles/import-host/${encodeURIComponent(host.id)}`,
        { method: 'POST', body: '{}' }
      );
      setShowCloudImport(false);
      await loadData();
      onProfilesChanged?.();
      setStatusMsg(res.existed ? `云主机「${host.name}」已在 SSH 主机簿中` : `已导入云主机「${host.name}」，可点击编辑补充密钥或密码`);
      if (res.profile && !res.existed) {
        setEditingProfile(res.profile);
        setHostModalOpen(true);
      }
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : '导入云主机失败');
    }
  };

  const handleReadVaultKeyFile = (file: File) => {
    if (file.size > 64 * 1024) {
      setStatusMsg('密钥文件超过 64 KB 上限');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      setImportKeyText(content.trim());
      setImportKeyFile(file.name);
      if (!importKeyName.trim()) {
        setImportKeyName(stripKeyExt(file.name));
      }
    };
    reader.readAsText(file);
  };

  const handleImportKeySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!importKeyName.trim() || !importKeyText.trim()) return;
    setKeySubmitting(true);
    try {
      await apiRequest('/api/terminal/keys', {
        method: 'POST',
        body: JSON.stringify({
          name: importKeyName.trim(),
          privateKey: importKeyText.trim(),
          passphrase: importKeyPassphrase,
          remark: importKeyRemark.trim(),
        }),
      });
      setImportKeyName('');
      setImportKeyText('');
      setImportKeyFile('');
      setImportKeyPassphrase('');
      setImportKeyRemark('');
      setKeyActionPanel('none');
      setStatusMsg('SSH 密钥/证书已校验并加密保存到密钥库');
      await loadData();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : '保存 SSH 密钥失败');
    } finally {
      setKeySubmitting(false);
    }
  };

  const handleGenerateKeySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!genKeyName.trim()) return;
    setKeySubmitting(true);
    try {
      await apiRequest('/api/terminal/keys/generate', {
        method: 'POST',
        body: JSON.stringify({
          name: genKeyName.trim(),
          keyType: genKeyType,
          remark: genKeyRemark.trim(),
        }),
      });
      setGenKeyName('');
      setGenKeyRemark('');
      setKeyActionPanel('none');
      setStatusMsg('已生成新的 SSH 密钥对，私钥已加密存储');
      await loadData();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : '生成 SSH 密钥失败');
    } finally {
      setKeySubmitting(false);
    }
  };

  const handleDeleteKey = async (key: SshKeyItem, force = false) => {
    try {
      const qs = force ? '?force=true' : '';
      await apiRequest(`/api/terminal/keys/${encodeURIComponent(key.id)}${qs}`, { method: 'DELETE' });
      setConfirmDeleteKeyId('');
      setStatusMsg(`已删除密钥「${key.name}」`);
      await loadData();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : '删除密钥失败');
    }
  };

  const handleCopy = async (text: string, tag: string, notice: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(tag);
      setStatusMsg(notice);
      setTimeout(() => setCopiedId(''), 1800);
    } catch {
      setStatusMsg('复制失败，请手动选中复制');
    }
  };

  const existingGroups = useMemo(
    () => Array.from(new Set(profiles.map((p) => p.groupName || '').filter(Boolean))),
    [profiles]
  );

  const filteredProfiles = useMemo(() => {
    const q = hostSearch.trim().toLowerCase();
    if (!q) return profiles;
    return profiles.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.host.toLowerCase().includes(q) ||
        p.username.toLowerCase().includes(q) ||
        (p.groupName || '').toLowerCase().includes(q) ||
        (p.sshKeyName || '').toLowerCase().includes(q)
    );
  }, [profiles, hostSearch]);

  return (
    <div className={compact ? 'space-y-3' : 'space-y-5'}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        {!compact ? (
          <div>
            <h2 className="text-lg font-semibold tracking-tight">终端与 SSH 主机管理</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              支持本机 PTY、远程 WebSSH、容器 Exec 终端，统一管理 SSH 密钥/证书库与快捷运维命令
            </p>
          </div>
        ) : (
          <div className="text-xs text-slate-500 dark:text-slate-400">
            本机 PTY / 远程 SSH / 容器 Exec 悬浮会话
          </div>
        )}
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setEditingProfile(null);
              setHostModalOpen(true);
            }}
            className="h-8 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            添加 SSH 主机
          </button>
          <button
            type="button"
            onClick={() => void createLocalSession()}
            className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <Monitor className="w-3.5 h-3.5" />
            新建本机终端
          </button>
        </div>
      </div>

      <FloatingNotice
        message={statusMsg}
        type="auto"
        onClose={() => setStatusMsg('')}
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Left Sidebar: SSH Host Book, Key Vault & Quick Commands */}
        <div className="lg:col-span-4 space-y-3">
          <div className="grid grid-cols-3 p-0.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-100/70 dark:bg-slate-900 text-xs font-medium">
            <button
              type="button"
              onClick={() => setLeftTab('hosts')}
              className={`h-8 rounded flex items-center justify-center gap-1 whitespace-nowrap transition-colors ${
                leftTab === 'hosts'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              <Plug className="w-3.5 h-3.5 shrink-0" />
              主机 ({profiles.length})
            </button>
            <button
              type="button"
              onClick={() => setLeftTab('keys')}
              className={`h-8 rounded flex items-center justify-center gap-1 whitespace-nowrap transition-colors ${
                leftTab === 'keys'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              <KeyRound className="w-3.5 h-3.5 shrink-0" />
              密钥库 ({sshKeys.length})
            </button>
            <button
              type="button"
              onClick={() => setLeftTab('commands')}
              className={`h-8 rounded flex items-center justify-center gap-1 whitespace-nowrap transition-colors ${
                leftTab === 'commands'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              <Zap className="w-3.5 h-3.5 shrink-0" />
              命令 ({quickCommands.length})
            </button>
          </div>

          {/* Tab 1: SSH Host Book */}
          {leftTab === 'hosts' && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3.5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold">SSH 主机簿</span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      const next = !showCloudImport;
                      setShowCloudImport(next);
                      if (next && cloudHosts.length === 0) void loadCloudHosts();
                    }}
                    title="从云主机资产快速导入"
                    className="h-7 px-2 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-[11px] font-medium text-slate-600 dark:text-slate-300 inline-flex items-center gap-1 whitespace-nowrap"
                  >
                    <CloudDownload className="w-3.5 h-3.5" />
                    云主机导入
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setEditingProfile(null);
                      setHostModalOpen(true);
                    }}
                    className="h-7 px-2.5 rounded bg-blue-600 hover:bg-blue-700 text-white text-[11px] font-medium inline-flex items-center gap-1 whitespace-nowrap"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    添加主机
                  </button>
                </div>
              </div>

              {showCloudImport && (
                <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-2.5 space-y-2">
                  <div className="flex items-center justify-between text-[11px] text-slate-500">
                    <span>选择云主机一键导入到 SSH 主机簿</span>
                    <button type="button" onClick={() => setShowCloudImport(false)} className="hover:text-slate-800 dark:hover:text-slate-200">
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  {cloudHosts.length === 0 ? (
                    <div className="text-[11px] text-slate-400 py-2 text-center">暂无可导入的云主机记录</div>
                  ) : (
                    <div className="space-y-1 max-h-36 overflow-y-auto">
                      {cloudHosts.map((h) => (
                        <button
                          key={h.id}
                          type="button"
                          onClick={() => void handleImportCloudHost(h)}
                          className="w-full text-left px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-blue-400 text-xs flex items-center justify-between gap-2"
                        >
                          <span className="font-medium truncate">{h.name}</span>
                          <span className="font-mono text-[11px] text-slate-500 shrink-0">{h.ipv4 || '无 IP'}</span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {profiles.length > 2 && (
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={hostSearch}
                    onChange={(e) => setHostSearch(e.target.value)}
                    placeholder="按主机名、IP、分组或密钥筛选..."
                    className="w-full h-8 pl-8 pr-2.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950 text-xs focus:outline-none focus:border-blue-500"
                  />
                </div>
              )}

              <div className="space-y-2 max-h-[430px] overflow-y-auto pr-0.5">
                {filteredProfiles.map((p) => {
                  const authLabel =
                    p.authType === 'privateKey'
                      ? p.sshKeyName
                        ? `密钥：${p.sshKeyName}`
                        : '独立私钥'
                      : '密码认证';
                  const isDeleting = confirmDeleteProfileId === p.id;
                  const isTesting = testingProfileId === p.id;

                  return (
                    <div
                      key={p.id}
                      className="rounded-md border border-slate-200 dark:border-slate-800 px-3 py-2.5 space-y-2 hover:border-slate-300 dark:hover:border-slate-700 transition-colors"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5 text-xs">
                            <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                              {p.name}
                            </span>
                            {p.groupName && (
                              <span className="text-[11px] text-slate-400 shrink-0">· {p.groupName}</span>
                            )}
                          </div>
                          <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5 tabular-nums">
                            {p.username}@{p.host}:{p.port}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                            {authLabel}
                            {p.notes ? ` · ${p.notes}` : ''}
                          </div>
                        </div>

                        <button
                          type="button"
                          onClick={() => void openSshSession(p)}
                          className="h-7 px-2.5 rounded bg-blue-600 hover:bg-blue-700 text-white text-[11px] font-medium inline-flex items-center gap-1 whitespace-nowrap shrink-0"
                        >
                          <Plug className="w-3 h-3" />
                          连接
                        </button>
                      </div>

                      <div className="flex items-center justify-between pt-1.5 border-t border-slate-100 dark:border-slate-800/80 text-[11px]">
                        <div className="flex items-center gap-3 text-slate-500 dark:text-slate-400">
                          <button
                            type="button"
                            disabled={isTesting}
                            onClick={() => void handleTestSavedProfile(p)}
                            className="inline-flex items-center gap-1 hover:text-blue-600 dark:hover:text-blue-400 disabled:opacity-50"
                          >
                            {isTesting ? (
                              <Loader2 className="w-3 h-3 animate-spin" />
                            ) : (
                              <Activity className="w-3 h-3" />
                            )}
                            测试
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setEditingProfile(p);
                              setHostModalOpen(true);
                            }}
                            className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100"
                          >
                            <Pencil className="w-3 h-3" />
                            编辑
                          </button>
                        </div>

                        {isDeleting ? (
                          <div className="flex items-center gap-2">
                            <span className="text-red-600 dark:text-red-400">确认删除？</span>
                            <button
                              type="button"
                              onClick={() => void handleDeleteProfile(p.id)}
                              className="font-medium text-red-600 hover:underline"
                            >
                              确定
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteProfileId('')}
                              className="text-slate-400 hover:text-slate-600"
                            >
                              取消
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteProfileId(p.id)}
                            className="inline-flex items-center gap-1 text-slate-400 hover:text-red-600"
                          >
                            <Trash2 className="w-3 h-3" />
                            删除
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}

                {filteredProfiles.length === 0 && (
                  <div className="rounded-md border border-dashed border-slate-200 dark:border-slate-800 py-8 px-4 text-center space-y-2.5">
                    <div className="text-xs text-slate-500 dark:text-slate-400">
                      {profiles.length === 0 ? '尚未添加任何远程 SSH 主机' : '未找到匹配的 SSH 主机'}
                    </div>
                    {profiles.length === 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          setEditingProfile(null);
                          setHostModalOpen(true);
                        }}
                        className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
                      >
                        <Plus className="w-3.5 h-3.5" />
                        立即添加 SSH 主机
                      </button>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Tab 2: SSH Key / Certificate Vault */}
          {leftTab === 'keys' && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3.5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold">SSH 密钥 / 证书库</span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setKeyActionPanel((v) => (v === 'import' ? 'none' : 'import'))}
                    className={`h-7 px-2 rounded border text-[11px] font-medium inline-flex items-center gap-1 whitespace-nowrap ${
                      keyActionPanel === 'import'
                        ? 'border-blue-500 text-blue-600 dark:text-blue-400 bg-blue-50/50 dark:bg-blue-950/30'
                        : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                    }`}
                  >
                    <Upload className="w-3 h-3" />
                    上传/导入
                  </button>
                  <button
                    type="button"
                    onClick={() => setKeyActionPanel((v) => (v === 'generate' ? 'none' : 'generate'))}
                    className="h-7 px-2.5 rounded bg-blue-600 hover:bg-blue-700 text-white text-[11px] font-medium inline-flex items-center gap-1 whitespace-nowrap"
                  >
                    <Sparkles className="w-3 h-3" />
                    生成密钥
                  </button>
                </div>
              </div>

              {/* Import / Upload Key Form */}
              {keyActionPanel === 'import' && (
                <form
                  onSubmit={handleImportKeySubmit}
                  className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/60 p-3 space-y-2"
                >
                  <div className="flex items-center justify-between text-xs font-medium">
                    <span>上传或粘贴已有私钥 / 证书</span>
                    <button
                      type="button"
                      onClick={() => setKeyActionPanel('none')}
                      className="text-slate-400 hover:text-slate-600"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <input
                    required
                    type="text"
                    value={importKeyName}
                    onChange={(e) => setImportKeyName(e.target.value)}
                    placeholder="密钥名称，如：AWS 东京业务证书"
                    className="w-full h-8 px-2.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs"
                  />
                  <input
                    ref={keyFileInputRef}
                    type="file"
                    accept=".pem,.key,.ppk,.cer,.crt,.txt,id_rsa,id_ed25519,id_ecdsa"
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (f) handleReadVaultKeyFile(f);
                      e.target.value = '';
                    }}
                    className="hidden"
                  />
                  <button
                    type="button"
                    onClick={() => keyFileInputRef.current?.click()}
                    className="w-full h-8 px-2.5 rounded border border-dashed border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:border-blue-500 text-xs text-slate-600 dark:text-slate-300 inline-flex items-center justify-center gap-1.5"
                  >
                    <Upload className="w-3.5 h-3.5" />
                    {importKeyFile ? `已选择：${importKeyFile}` : '从本地选择 .pem / .key / id_rsa 文件'}
                  </button>
                  <textarea
                    required
                    rows={3}
                    value={importKeyText}
                    onChange={(e) => setImportKeyText(e.target.value)}
                    placeholder="或直接粘贴 -----BEGIN ... PRIVATE KEY----- 私钥内容"
                    className="w-full p-2 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-[11px] font-mono"
                  />
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      type="password"
                      value={importKeyPassphrase}
                      onChange={(e) => setImportKeyPassphrase(e.target.value)}
                      placeholder="私钥口令（无则留空）"
                      className="h-8 px-2.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs"
                    />
                    <input
                      type="text"
                      value={importKeyRemark}
                      onChange={(e) => setImportKeyRemark(e.target.value)}
                      placeholder="备注（可选）"
                      className="h-8 px-2.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={keySubmitting}
                    className="w-full h-8 rounded bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center justify-center gap-1.5 disabled:opacity-50"
                  >
                    {keySubmitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                    加密保存到密钥库
                  </button>
                </form>
              )}

              {/* Generate Key Pair Form */}
              {keyActionPanel === 'generate' && (
                <form
                  onSubmit={handleGenerateKeySubmit}
                  className="rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50/40 dark:bg-blue-950/20 p-3 space-y-2"
                >
                  <div className="flex items-center justify-between text-xs font-medium">
                    <span>服务端一键生成 SSH 密钥对</span>
                    <button
                      type="button"
                      onClick={() => setKeyActionPanel('none')}
                      className="text-slate-400 hover:text-slate-600"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <div className="grid grid-cols-12 gap-2">
                    <input
                      required
                      type="text"
                      value={genKeyName}
                      onChange={(e) => setGenKeyName(e.target.value)}
                      placeholder="密钥名称，如：运维统一密钥"
                      className="col-span-7 h-8 px-2.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs"
                    />
                    <select
                      value={genKeyType}
                      onChange={(e) => setGenKeyType(e.target.value as 'ed25519' | 'rsa')}
                      className="col-span-5 h-8 px-2 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs"
                    >
                      <option value="ed25519">ED25519 (推荐)</option>
                      <option value="rsa">RSA 4096</option>
                    </select>
                  </div>
                  <input
                    type="text"
                    value={genKeyRemark}
                    onChange={(e) => setGenKeyRemark(e.target.value)}
                    placeholder="备注用途（可选）"
                    className="w-full h-8 px-2.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs"
                  />
                  <button
                    type="submit"
                    disabled={keySubmitting}
                    className="w-full h-8 rounded bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center justify-center gap-1.5 disabled:opacity-50"
                  >
                    {keySubmitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                    生成并加密入库
                  </button>
                </form>
              )}

              {/* Saved Keys List */}
              <div className="space-y-2 max-h-[420px] overflow-y-auto pr-0.5">
                {sshKeys.map((k) => {
                  const linked = k.linkedProfileCount ?? 0;
                  const isDeleting = confirmDeleteKeyId === k.id;
                  return (
                    <div
                      key={k.id}
                      className="rounded-md border border-slate-200 dark:border-slate-800 px-3 py-2.5 space-y-1.5"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5 text-xs">
                            <FileKey2 className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400 shrink-0" />
                            <span className="font-semibold truncate">{k.name}</span>
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono truncate mt-0.5 tabular-nums">
                            {k.keyType} · 关联 {linked} 台主机{k.hasPassphrase ? ' · 口令保护' : ''}
                          </div>
                          {k.fingerprint && (
                            <div className="text-[11px] text-slate-400 font-mono truncate mt-0.5">
                              {k.fingerprint}
                            </div>
                          )}
                          {k.remark && (
                            <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                              {k.remark}
                            </div>
                          )}
                        </div>
                      </div>

                      <div className="flex items-center justify-between pt-1.5 border-t border-slate-100 dark:border-slate-800/80 text-[11px]">
                        <div className="flex items-center gap-2.5 text-slate-500 dark:text-slate-400">
                          {k.publicKey ? (
                            <>
                              <button
                                type="button"
                                onClick={() => void handleCopy(k.publicKey || '', `${k.id}-pub`, '已复制 SSH 公钥')}
                                className="inline-flex items-center gap-1 hover:text-blue-600 dark:hover:text-blue-400"
                              >
                                {copiedId === `${k.id}-pub` ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                                公钥
                              </button>
                              <button
                                type="button"
                                onClick={() =>
                                  void handleCopy(
                                    `mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '${k.publicKey}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys`,
                                    `${k.id}-cmd`,
                                    '已复制目标主机免密授权命令'
                                  )
                                }
                                className="inline-flex items-center gap-1 hover:text-blue-600 dark:hover:text-blue-400"
                              >
                                {copiedId === `${k.id}-cmd` ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                                授权命令
                              </button>
                            </>
                          ) : (
                            <span className="text-slate-400">仅保存加密私钥</span>
                          )}
                        </div>

                        {isDeleting ? (
                          <div className="flex items-center gap-2">
                            <span className="text-red-600 dark:text-red-400">
                              {linked > 0 ? `解绑 ${linked} 台并删除？` : '确认删除？'}
                            </span>
                            <button
                              type="button"
                              onClick={() => void handleDeleteKey(k, linked > 0)}
                              className="font-medium text-red-600 hover:underline"
                            >
                              确定
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteKeyId('')}
                              className="text-slate-400 hover:text-slate-600"
                            >
                              取消
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteKeyId(k.id)}
                            className="inline-flex items-center gap-1 text-slate-400 hover:text-red-600"
                          >
                            <Trash2 className="w-3 h-3" />
                            删除
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}

                {sshKeys.length === 0 && (
                  <div className="rounded-md border border-dashed border-slate-200 dark:border-slate-800 py-8 px-4 text-center space-y-2">
                    <div className="text-xs text-slate-500 dark:text-slate-400">暂无保存的 SSH 密钥或证书</div>
                    <div className="text-[11px] text-slate-400">
                      上传云厂商 .pem 私钥或一键生成密钥对后，添加主机时即可直接勾选复用
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Tab 3: Quick Commands */}
          {leftTab === 'commands' && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3.5 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold">点击一键下发到终端</span>
                <button
                  type="button"
                  onClick={() => setShowAddCmd((v) => !v)}
                  className="text-xs text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                >
                  {showAddCmd ? <X className="w-3.5 h-3.5" /> : <Plus className="w-3.5 h-3.5" />}
                  {showAddCmd ? '收起' : '添加命令'}
                </button>
              </div>

              {showAddCmd && (
                <form onSubmit={handleAddQuickCommand} className="space-y-2 pb-3 border-b border-slate-200 dark:border-slate-800">
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      required
                      placeholder="命令名称"
                      value={cmdDraft.name}
                      onChange={(e) => setCmdDraft({ ...cmdDraft, name: e.target.value })}
                      className="h-8 px-2.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                    />
                    <input
                      placeholder="分类 (如 Docker)"
                      value={cmdDraft.category}
                      onChange={(e) => setCmdDraft({ ...cmdDraft, category: e.target.value })}
                      className="h-8 px-2.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                    />
                  </div>
                  <input
                    required
                    placeholder="Shell 命令内容"
                    value={cmdDraft.command}
                    onChange={(e) => setCmdDraft({ ...cmdDraft, command: e.target.value })}
                    className="w-full h-8 px-2.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                  />
                  <div className="flex items-center justify-between">
                    <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-500">
                      <input
                        type="checkbox"
                        checked={cmdDraft.autoEnter}
                        onChange={(e) => setCmdDraft({ ...cmdDraft, autoEnter: e.target.checked })}
                      />
                      下发后自动回车执行
                    </label>
                    <button type="submit" className="h-7 px-3 rounded bg-blue-600 text-white text-xs font-medium">保存</button>
                  </div>
                </form>
              )}

              <div className="space-y-1.5 max-h-[430px] overflow-y-auto">
                {quickCommands.map((qc) => (
                  <div
                    key={qc.id}
                    className="rounded-md border border-slate-200 dark:border-slate-800 px-3 py-2 flex items-center justify-between gap-2 hover:border-blue-400/60 transition-colors"
                  >
                    <button
                      type="button"
                      onClick={() => sendQuickCommand(qc)}
                      className="min-w-0 flex-1 text-left"
                    >
                      <div className="flex items-center gap-1.5 text-xs">
                        <span className="font-medium truncate">{qc.name}</span>
                        <span className="text-[11px] text-slate-400">· {qc.category}</span>
                      </div>
                      <div className="font-mono text-[11px] text-slate-500 truncate mt-0.5">{qc.command}</div>
                    </button>
                    <div className="flex items-center gap-1 shrink-0">
                      <button
                        type="button"
                        onClick={() => sendQuickCommand(qc)}
                        title="发送到终端"
                        className="p-1.5 rounded text-blue-600 hover:bg-blue-50 dark:hover:bg-blue-950/40"
                      >
                        <Send className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => persistQuickCommands(quickCommands.filter((x) => x.id !== qc.id))}
                        title="删除快捷命令"
                        className="p-1.5 rounded text-slate-400 hover:text-red-600"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Right Terminal Viewport */}
        <div
          className={`lg:col-span-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 overflow-hidden flex flex-col ${
            compact ? 'min-h-[420px]' : 'min-h-[540px]'
          }`}
        >
          <div className="h-10 border-b border-slate-800 bg-slate-900 px-3 flex items-center gap-2 overflow-x-auto">
            {sessions.map((s) => (
              <div
                key={s.id}
                className={`h-7 px-2.5 rounded text-xs font-mono inline-flex items-center gap-2 cursor-pointer shrink-0 ${
                  activeSessionId === s.id
                    ? 'bg-blue-600 text-white'
                    : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                }`}
                onClick={() => setActiveSessionId(s.id)}
              >
                <TerminalIcon className="w-3 h-3" />
                <span>{s.title}</span>
                <button
                  type="button"
                  onClick={async (e) => {
                    e.stopPropagation();
                    await apiRequest(`/api/terminal/sessions/${encodeURIComponent(s.id)}`, { method: 'DELETE' });
                    if (activeSessionId === s.id) setActiveSessionId('');
                    await loadData();
                  }}
                  className="opacity-70 hover:opacity-100"
                >
                  ×
                </button>
              </div>
            ))}
            {sessions.length === 0 && (
              <span className="text-xs text-slate-400">点击“新建本机终端”、从容器管理进入 Exec，或从左侧 SSH 主机簿一键连接</span>
            )}
          </div>
          <div ref={termContainerRef} className="flex-1 p-2" />
        </div>
      </div>

      <SshHostModal
        open={hostModalOpen}
        editingProfile={editingProfile}
        sshKeys={sshKeys}
        existingGroups={existingGroups}
        onClose={() => {
          setHostModalOpen(false);
          setEditingProfile(null);
        }}
        onKeysChanged={loadData}
        onSaved={async (savedProfile, isNew) => {
          setStatusMsg(isNew ? `SSH 主机「${savedProfile.name}」已加密保存并同步为集群节点` : `已更新 SSH 主机「${savedProfile.name}」`);
          await loadData();
          onProfilesChanged?.();
        }}
      />
    </div>
  );
};
