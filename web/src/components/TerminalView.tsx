import React, { useEffect, useRef, useState, useCallback } from 'react';
import {
  Terminal as TerminalIcon,
  Plus,
  Trash2,
  Plug,
  Monitor,
  Zap,
  Send,
  X,
} from 'lucide-react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { apiRequest } from '../lib/api';
import type { DockerExecRequest, QuickCommandItem, SshProfile, TerminalSession } from '../types';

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

interface TerminalViewProps {
  pendingDockerExec?: DockerExecRequest | null;
  onConsumeDockerExec?: () => void;
  compact?: boolean;
}

export const TerminalView: React.FC<TerminalViewProps> = ({
  pendingDockerExec,
  onConsumeDockerExec,
  compact = false,
}) => {
  const [profiles, setProfiles] = useState<SshProfile[]>([]);
  const [sessions, setSessions] = useState<TerminalSession[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string>('');
  const [statusMsg, setStatusMsg] = useState('');
  const [leftTab, setLeftTab] = useState<'commands' | 'hosts'>('commands');
  const [quickCommands, setQuickCommands] = useState<QuickCommandItem[]>(() => loadQuickCommands());
  const [showAddCmd, setShowAddCmd] = useState(false);
  const [cmdDraft, setCmdDraft] = useState({ name: '', category: '自定义', command: '', autoEnter: true });

  const [newProfile, setNewProfile] = useState({
    name: '',
    host: '',
    port: 22,
    username: 'root',
    authType: 'password' as 'password' | 'privateKey',
    secret: '',
  });

  const termContainerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  const loadData = useCallback(async () => {
    const [pRes, sRes] = await Promise.all([
      apiRequest<{ profiles?: SshProfile[] } | SshProfile[]>('/api/terminal/profiles').catch(() => ({ profiles: [] })),
      apiRequest<{ sessions?: TerminalSession[] } | TerminalSession[]>('/api/terminal/sessions').catch(() => ({ sessions: [] })),
    ]);
    const pList = Array.isArray(pRes) ? pRes : pRes.profiles || [];
    const sList = Array.isArray(sRes) ? sRes : sRes.sessions || [];
    setProfiles(pList);
    setSessions(sList);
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

  const createProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newProfile.name.trim() || !newProfile.host.trim()) return;
    try {
      await apiRequest('/api/terminal/profiles', {
        method: 'POST',
        body: JSON.stringify(newProfile),
      });
      setNewProfile({ name: '', host: '', port: 22, username: 'root', authType: 'password', secret: '' });
      setStatusMsg('SSH 主机凭据已加密保存');
      await loadData();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : '保存 SSH 凭据失败');
    }
  };

  return (
    <div className={compact ? 'space-y-3' : 'space-y-5'}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        {!compact ? (
          <div>
            <h2 className="text-lg font-semibold tracking-tight">终端与快捷命令</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              支持本机 PTY、远程 WebSSH、容器 Exec 终端，配合自定义快捷命令库一键下发执行
            </p>
          </div>
        ) : (
          <div className="text-xs text-slate-500 dark:text-slate-400">
            本机 PTY / 远程 SSH / 容器 Exec 悬浮会话
          </div>
        )}
        <button
          type="button"
          onClick={() => void createLocalSession()}
          className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
        >
          <Monitor className="w-3.5 h-3.5" />
          新建本机终端
        </button>
      </div>

      {statusMsg && (
        <div className="rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 px-3.5 py-2 text-xs text-blue-800 dark:text-blue-200 flex items-center justify-between">
          <span>{statusMsg}</span>
          <button type="button" onClick={() => setStatusMsg('')} className="hover:underline">关闭</button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Left Sidebar: Quick Commands & SSH Host Book */}
        <div className="lg:col-span-4 space-y-3">
          <div className="grid grid-cols-2 p-0.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-100/70 dark:bg-slate-900 text-xs font-medium">
            <button
              type="button"
              onClick={() => setLeftTab('commands')}
              className={`h-8 rounded flex items-center justify-center gap-1.5 transition-colors ${
                leftTab === 'commands'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              <Zap className="w-3.5 h-3.5" />
              快捷命令 ({quickCommands.length})
            </button>
            <button
              type="button"
              onClick={() => setLeftTab('hosts')}
              className={`h-8 rounded flex items-center justify-center gap-1.5 transition-colors ${
                leftTab === 'hosts'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              <Plug className="w-3.5 h-3.5" />
              SSH 主机簿 ({profiles.length})
            </button>
          </div>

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

          {leftTab === 'hosts' && (
            <div className="space-y-3">
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3.5 space-y-2">
                <div className="text-xs font-semibold">已保存 SSH 主机</div>
                <div className="space-y-1.5 max-h-56 overflow-y-auto">
                  {profiles.map((p) => (
                    <div key={p.id} className="flex items-center justify-between rounded-md border border-slate-200 dark:border-slate-800 px-3 py-2 text-xs">
                      <div className="min-w-0">
                        <div className="font-medium truncate">{p.name}</div>
                        <div className="font-mono text-[11px] text-slate-500 truncate">{p.username}@{p.host}:{p.port}</div>
                      </div>
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => void openSshSession(p)}
                          className="p-1.5 rounded text-blue-600 hover:bg-blue-50 dark:hover:bg-blue-950/40"
                          title="连接"
                        >
                          <Plug className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            await apiRequest(`/api/terminal/profiles/${encodeURIComponent(p.id)}`, { method: 'DELETE' });
                            await loadData();
                          }}
                          className="p-1.5 rounded text-slate-400 hover:text-red-600"
                          title="删除"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  ))}
                  {profiles.length === 0 && (
                    <div className="text-xs text-slate-400 py-3 text-center">暂无 SSH 主机记录</div>
                  )}
                </div>
              </div>

              <form onSubmit={createProfile} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3.5 space-y-2">
                <div className="text-xs font-semibold">添加 SSH 主机</div>
                <input
                  placeholder="主机备注名"
                  value={newProfile.name}
                  onChange={(e) => setNewProfile({ ...newProfile, name: e.target.value })}
                  className="w-full h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                />
                <div className="grid grid-cols-3 gap-2">
                  <input
                    placeholder="IP 或域名"
                    value={newProfile.host}
                    onChange={(e) => setNewProfile({ ...newProfile, host: e.target.value })}
                    className="col-span-2 h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                  />
                  <input
                    type="number"
                    placeholder="22"
                    value={newProfile.port}
                    onChange={(e) => setNewProfile({ ...newProfile, port: Number(e.target.value) || 22 })}
                    className="h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                  />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    placeholder="用户名 (root)"
                    value={newProfile.username}
                    onChange={(e) => setNewProfile({ ...newProfile, username: e.target.value })}
                    className="h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
                  />
                  <input
                    type="password"
                    placeholder="密码或私钥"
                    value={newProfile.secret}
                    onChange={(e) => setNewProfile({ ...newProfile, secret: e.target.value })}
                    className="h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                  />
                </div>
                <button type="submit" className="w-full h-8 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center justify-center gap-1">
                  <Plus className="w-3.5 h-3.5" /> 保存主机
                </button>
              </form>
            </div>
          )}
        </div>

        {/* Right Terminal Viewport */}
        <div
          className={`lg:col-span-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 overflow-hidden flex flex-col ${
            compact ? 'min-h-[420px]' : 'min-h-[520px]'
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
              <span className="text-xs text-slate-400">点击“新建本机终端”、从容器管理进入 Exec，或从 SSH 主机簿连接</span>
            )}
          </div>
          <div ref={termContainerRef} className="flex-1 p-2" />
        </div>
      </div>
    </div>
  );
};
