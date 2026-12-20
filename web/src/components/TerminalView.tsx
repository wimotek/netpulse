import React, { useEffect, useRef, useState, useCallback } from 'react';
import { Terminal as TerminalIcon, Plus, Trash2, Plug, Monitor } from 'lucide-react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { apiRequest } from '../lib/api';
import type { SshProfile, TerminalSession } from '../types';

export const TerminalView: React.FC = () => {
  const [profiles, setProfiles] = useState<SshProfile[]>([]);
  const [sessions, setSessions] = useState<TerminalSession[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string>('');
  const [statusMsg, setStatusMsg] = useState('');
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
    const [p, s] = await Promise.all([
      apiRequest<SshProfile[]>('/api/terminal/profiles').catch(() => []),
      apiRequest<TerminalSession[]>('/api/terminal/sessions').catch(() => []),
    ]);
    setProfiles(Array.isArray(p) ? p : []);
    setSessions(Array.isArray(s) ? s : []);
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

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
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">WebSSH 与持久化终端</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            基于 Go 原生 SSH 与 PTY 实现的浏览器终端，支持会话保活与多主机快速切换
          </p>
        </div>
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
        <div className="lg:col-span-4 space-y-4">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2.5">
            <div className="text-xs font-semibold text-slate-700 dark:text-slate-200">SSH 主机簿 ({profiles.length})</div>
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

          <form onSubmit={createProfile} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2.5">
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

        <div className="lg:col-span-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 overflow-hidden flex flex-col min-h-[460px]">
          <div className="h-10 border-b border-slate-800 bg-slate-900 px-3 flex items-center gap-2 overflow-x-auto">
            {sessions.map((s) => (
              <div
                key={s.id}
                className={`h-7 px-2.5 rounded text-xs font-mono inline-flex items-center gap-2 cursor-pointer ${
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
              <span className="text-xs text-slate-400">点击左侧主机或“新建本机终端”开启会话</span>
            )}
          </div>
          <div ref={termContainerRef} className="flex-1 p-2" />
        </div>
      </div>
    </div>
  );
};
