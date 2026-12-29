import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useConfirm } from './ConfirmModal';
import {
  Plus,
  RefreshCw,
  Trash2,
  FileText,
  FolderOpen,
  Play,
  Square,
  RotateCw,
  Sparkles,
  Puzzle,
  X,
  ChevronLeft,
  ChevronRight,
  Layers,
  Pencil,
  Globe,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type {
  PanelNode,
  PanelWebsite,
  RuntimeEnvironmentItem,
  RuntimeExtensionTemplate,
  RuntimeLanguage,
} from '../types';
import { FloatingNotice } from './FloatingNotice';

interface RuntimesViewProps {
  nodeId: string;
  nodes: PanelNode[];
  onChangeNode: (id: string) => void;
  onOpenPathInFiles: (dirPath: string) => void;
  onOpenFloatingFiles?: (dirPath: string, filePath?: string) => void;
}

interface VersionPreset {
  version: string;
  image: string;
  mode?: 'traditional' | 'swoole' | 'thinkphp' | 'async';
  port?: string;
}

const LANGUAGES: Array<{
  id: RuntimeLanguage;
  label: string;
  defaultVersion: string;
  defaultPort: string;
  defaultImage: string;
  defaultMode: 'traditional' | 'swoole' | 'thinkphp' | 'async';
  defaultRunCmd: string;
  presets: VersionPreset[];
}> = [
  {
    id: 'php',
    label: 'PHP',
    defaultVersion: '8.3',
    defaultPort: '9000',
    defaultImage: 'php:8.3-fpm-alpine',
    defaultMode: 'traditional',
    defaultRunCmd: '',
    presets: [
      { version: '8.4', image: 'php:8.4-fpm-alpine', mode: 'traditional', port: '9000' },
      { version: '8.3', image: 'php:8.3-fpm-alpine', mode: 'traditional', port: '9000' },
      { version: '8.2', image: 'php:8.2-fpm-alpine', mode: 'traditional', port: '9000' },
      { version: '8.1', image: 'php:8.1-fpm-alpine', mode: 'traditional', port: '9000' },
      { version: '7.4', image: 'php:7.4-fpm-alpine', mode: 'traditional', port: '9000' },
      { version: '8.3-swoole', image: 'phpswoole/swoole:php8.3-alpine', mode: 'swoole', port: '9501' },
      { version: '8.2-swoole', image: 'phpswoole/swoole:php8.2-alpine', mode: 'swoole', port: '9501' },
    ],
  },
  {
    id: 'node',
    label: 'Node.js',
    defaultVersion: '22',
    defaultPort: '3000',
    defaultImage: 'node:22-alpine',
    defaultMode: 'async',
    defaultRunCmd: 'npm run start',
    presets: [
      { version: '22', image: 'node:22-alpine', mode: 'async', port: '3000' },
      { version: '20', image: 'node:20-alpine', mode: 'async', port: '3000' },
      { version: '18', image: 'node:18-alpine', mode: 'async', port: '3000' },
    ],
  },
  {
    id: 'java',
    label: 'Java',
    defaultVersion: '21',
    defaultPort: '8080',
    defaultImage: 'eclipse-temurin:21-jre-alpine',
    defaultMode: 'async',
    defaultRunCmd: 'java -jar app.jar',
    presets: [
      { version: '21', image: 'eclipse-temurin:21-jre-alpine', mode: 'async', port: '8080' },
      { version: '17', image: 'eclipse-temurin:17-jre-alpine', mode: 'async', port: '8080' },
      { version: '11', image: 'eclipse-temurin:11-jre-alpine', mode: 'async', port: '8080' },
    ],
  },
  {
    id: 'go',
    label: 'Go',
    defaultVersion: '1.23',
    defaultPort: '8080',
    defaultImage: 'golang:1.23-alpine',
    defaultMode: 'async',
    defaultRunCmd: './server',
    presets: [
      { version: '1.24', image: 'golang:1.24-alpine', mode: 'async', port: '8080' },
      { version: '1.23', image: 'golang:1.23-alpine', mode: 'async', port: '8080' },
      { version: '1.22', image: 'golang:1.22-alpine', mode: 'async', port: '8080' },
    ],
  },
  {
    id: 'python',
    label: 'Python',
    defaultVersion: '3.12',
    defaultPort: '8000',
    defaultImage: 'python:3.12-alpine',
    defaultMode: 'async',
    defaultRunCmd: 'uvicorn main:app --host 127.0.0.1 --port 8000',
    presets: [
      { version: '3.13', image: 'python:3.13-alpine', mode: 'async', port: '8000' },
      { version: '3.12', image: 'python:3.12-alpine', mode: 'async', port: '8000' },
      { version: '3.11', image: 'python:3.11-alpine', mode: 'async', port: '8000' },
    ],
  },
  {
    id: 'dotnet',
    label: '.NET',
    defaultVersion: '8.0',
    defaultPort: '5000',
    defaultImage: 'mcr.microsoft.com/dotnet/aspnet:8.0',
    defaultMode: 'async',
    defaultRunCmd: 'dotnet App.dll',
    presets: [
      { version: '9.0', image: 'mcr.microsoft.com/dotnet/aspnet:9.0', mode: 'async', port: '5000' },
      { version: '8.0', image: 'mcr.microsoft.com/dotnet/aspnet:8.0', mode: 'async', port: '5000' },
    ],
  },
];

const RUNTIME_MODE_LABEL: Record<string, string> = {
  traditional: 'PHP-FPM (FastCGI)',
  swoole: 'Swoole 协程反代',
  thinkphp: 'ThinkPHP 常驻反代',
  async: '常驻进程反代',
};

function computeDefaultUpstream(language: RuntimeLanguage, mode: string, port: string): string {
  const cleanPort = port.trim() || (language === 'php' ? '9000' : '8080');
  if (language === 'php' && (!mode || mode === 'traditional')) {
    return `127.0.0.1:${cleanPort}`;
  }
  return `http://127.0.0.1:${cleanPort}`;
}

export const RuntimesView: React.FC<RuntimesViewProps> = ({
  nodeId,
  nodes,
  onChangeNode,
  onOpenPathInFiles,
  onOpenFloatingFiles,
}) => {
  const { confirm, confirmDialog } = useConfirm();
  const [lang, setLang] = useState<RuntimeLanguage>('php');
  const [items, setItems] = useState<RuntimeEnvironmentItem[]>([]);
  const [websites, setWebsites] = useState<PanelWebsite[]>([]);
  const [extTemplates, setExtTemplates] = useState<RuntimeExtensionTemplate[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [autoRefreshSec, setAutoRefreshSec] = useState<number>(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error' | 'info'; msg: string } | null>(null);

  // Create / Edit modal
  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState({
    name: '',
    source: 'appstore',
    version: '8.3',
    image: 'php:8.3-fpm-alpine',
    directory: '/opt/netpulse/data/runtimes/php/app-1',
    port: '9000',
    runtimeMode: 'traditional' as 'traditional' | 'swoole' | 'thinkphp' | 'async',
    upstreamAddress: '127.0.0.1:9000',
    runCommand: '',
    extensionsRaw: '',
    remark: '',
  });

  // Extension templates modal
  const [extModalOpen, setExtModalOpen] = useState(false);
  // Logs modal
  const [logTarget, setLogTarget] = useState<RuntimeEnvironmentItem | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [rtRes, extRes, siteRes] = await Promise.all([
        apiRequest<{ runtimes?: RuntimeEnvironmentItem[] }>(`/api/panel/runtimes?nodeId=${encodeURIComponent(nodeId)}`),
        apiRequest<{ templates?: RuntimeExtensionTemplate[] }>('/api/panel/runtimes/extensions').catch(() => ({
          templates: [],
        })),
        apiRequest<{ websites?: PanelWebsite[] }>(`/api/panel/websites?nodeId=${encodeURIComponent(nodeId)}`).catch(() => ({
          websites: [],
        })),
      ]);
      setItems(rtRes.runtimes || []);
      setExtTemplates(extRes.templates || []);
      setWebsites(siteRes.websites || []);
      setFeedback((prev) => (prev?.type === 'error' ? null : prev));
    } catch (err) {
      setFeedback({ type: 'error', msg: err instanceof Error ? err.message : '加载运行环境失败' });
    } finally {
      setLoading(false);
    }
  }, [nodeId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (!autoRefreshSec) return;
    const t = window.setInterval(() => void loadData(), autoRefreshSec * 1000);
    return () => window.clearInterval(t);
  }, [autoRefreshSec, loadData]);

  useEffect(() => {
    setPage(1);
  }, [lang, pageSize]);

  const sitesByRuntime = useMemo(() => {
    const map = new Map<string, PanelWebsite[]>();
    for (const w of websites) {
      if (!w.runtimeId) continue;
      const arr = map.get(w.runtimeId) || [];
      arr.push(w);
      map.set(w.runtimeId, arr);
    }
    return map;
  }, [websites]);

  const filtered = useMemo(() => items.filter((i) => i.language === lang), [items, lang]);
  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const paged = useMemo(() => {
    const start = (page - 1) * pageSize;
    return filtered.slice(start, start + pageSize);
  }, [filtered, page, pageSize]);

  const currentLangMeta = useMemo(
    () => LANGUAGES.find((l) => l.id === lang) || LANGUAGES[0],
    [lang]
  );

  const langExtTemplates = useMemo(
    () => extTemplates.filter((t) => t.language === lang),
    [extTemplates, lang]
  );

  const openCreateModal = () => {
    const meta = currentLangMeta;
    const seq = filtered.length + 1;
    const defaultName = `${lang}-${meta.defaultVersion.replace(/[^a-z0-9]/gi, '')}-${seq}`;
    setEditingId(null);
    setForm({
      name: defaultName,
      source: 'appstore',
      version: meta.defaultVersion,
      image: meta.defaultImage,
      directory: `/opt/netpulse/data/runtimes/${lang}/${defaultName}`,
      port: meta.defaultPort,
      runtimeMode: meta.defaultMode,
      upstreamAddress: computeDefaultUpstream(lang, meta.defaultMode, meta.defaultPort),
      runCommand: meta.defaultRunCmd,
      extensionsRaw: lang === 'php' ? 'bcmath, gd, pdo_mysql, redis, opcache' : '',
      remark: '',
    });
    setModalOpen(true);
  };

  const openEditModal = (rt: RuntimeEnvironmentItem) => {
    const rtLang = (rt.language || lang) as RuntimeLanguage;
    const mode = (rt.runtimeMode || (rtLang === 'php' ? 'traditional' : 'async')) as
      | 'traditional'
      | 'swoole'
      | 'thinkphp'
      | 'async';
    setEditingId(rt.id);
    setForm({
      name: rt.name,
      source: rt.source || 'appstore',
      version: rt.version || '',
      image: rt.image || '',
      directory: rt.directory || '',
      port: rt.port || '',
      runtimeMode: mode,
      upstreamAddress: rt.upstreamAddress || computeDefaultUpstream(rtLang, mode, rt.port || ''),
      runCommand: rt.runCommand || '',
      extensionsRaw: (rt.extensions || []).join(', '),
      remark: rt.remark || '',
    });
    setModalOpen(true);
  };

  const applyVersionPreset = (preset: VersionPreset) => {
    const nextMode = preset.mode || form.runtimeMode;
    const nextPort = preset.port || form.port;
    setForm((prev) => ({
      ...prev,
      version: preset.version,
      image: preset.image,
      runtimeMode: nextMode,
      port: nextPort,
      upstreamAddress: computeDefaultUpstream(lang, nextMode, nextPort),
    }));
  };

  const handleSave = async () => {
    if (!form.name.trim()) {
      setFeedback({ type: 'error', msg: '请输入运行环境名称' });
      return;
    }
    setBusy('save');
    try {
      const extensions = form.extensionsRaw
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const payload = {
        nodeId,
        language: lang,
        name: form.name.trim(),
        source: form.source,
        version: form.version.trim(),
        image: form.image.trim(),
        directory: form.directory.trim(),
        port: form.port.trim(),
        runtimeMode: form.runtimeMode,
        upstreamAddress:
          form.upstreamAddress.trim() || computeDefaultUpstream(lang, form.runtimeMode, form.port),
        runCommand: form.runCommand.trim(),
        extensions,
        remark: form.remark.trim(),
      };
      if (editingId) {
        await apiRequest(`/api/panel/runtimes/${encodeURIComponent(editingId)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        setFeedback({ type: 'success', msg: `运行环境 ${form.name.trim()} 配置已更新` });
      } else {
        await apiRequest('/api/panel/runtimes', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        setFeedback({ type: 'success', msg: `运行环境 ${form.name.trim()} 已创建并启动，可在「新增网站」中直接选用` });
      }
      setModalOpen(false);
      await loadData();
    } catch (err) {
      setFeedback({ type: 'error', msg: err instanceof Error ? err.message : '保存运行环境失败' });
    } finally {
      setBusy(null);
    }
  };

  const handleAction = async (rt: RuntimeEnvironmentItem, action: 'start' | 'stop' | 'restart' | 'delete') => {
    if (action === 'delete') {
      const boundSites = sitesByRuntime.get(rt.id) || [];
      const prompt =
        boundSites.length > 0
          ? `运行环境「${rt.name}」当前正被 ${boundSites.length} 个站点使用（${boundSites
              .slice(0, 3)
              .map((s) => s.primaryDomain)
              .join(', ')}${boundSites.length > 3 ? ' 等' : ''}）。删除后这些站点将无法访问上游，确认继续删除？`
          : `确认删除运行环境「${rt.name}」？（运行目录文件将被保留）`;
      if (!(await confirm(prompt))) return;
    }
    setBusy(`${action}-${rt.id}`);
    try {
      if (action === 'delete') {
        await apiRequest(`/api/panel/runtimes/${encodeURIComponent(rt.id)}?nodeId=${encodeURIComponent(nodeId)}`, {
          method: 'DELETE',
        });
        setFeedback({ type: 'success', msg: `已删除 ${rt.name}` });
      } else {
        await apiRequest(`/api/panel/runtimes/${encodeURIComponent(rt.id)}/${action}`, {
          method: 'POST',
          body: JSON.stringify({ nodeId }),
        });
        setFeedback({ type: 'success', msg: `${rt.name} 已执行 ${action}` });
      }
      await loadData();
    } catch (err) {
      setFeedback({ type: 'error', msg: err instanceof Error ? err.message : '操作失败' });
    } finally {
      setBusy(null);
    }
  };

  const handleCleanCache = async () => {
    setBusy('clean-cache');
    try {
      const res = await apiRequest<{ message?: string }>('/api/panel/runtimes/clean-cache', {
        method: 'POST',
        body: JSON.stringify({ nodeId }),
      });
      setFeedback({ type: 'success', msg: res.message || '构建缓存已清理，释放空间' });
    } catch (err) {
      setFeedback({ type: 'error', msg: err instanceof Error ? err.message : '清理失败' });
    } finally {
      setBusy(null);
    }
  };

  const openDir = (dir: string) => {
    if (onOpenFloatingFiles) onOpenFloatingFiles(dir);
    else onOpenPathInFiles(dir);
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-white tracking-tight flex items-center gap-2">
            <Layers className="w-5 h-5 text-blue-600 dark:text-blue-400" />
            运行环境
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            在此统一定义多语言运行时、连接模式与默认上游地址；在「网站 → 新增网站」时只需直接勾选运行环境，无需重复配置底层参数。
          </p>
        </div>
        <select
          value={nodeId}
          onChange={(e) => onChangeNode(e.target.value)}
          className="h-8 px-2.5 text-xs rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200"
        >
          {nodes.map((n) => (
            <option key={n.id} value={n.id}>
              节点: {n.name}
            </option>
          ))}
        </select>
      </div>

      <FloatingNotice
        message={feedback?.msg}
        type={feedback?.type || 'info'}
        onClose={() => setFeedback(null)}
      />

      {/* Language Tabs */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-1 flex flex-wrap items-center gap-1">
        {LANGUAGES.map((l) => {
          const active = lang === l.id;
          const cnt = items.filter((i) => i.language === l.id).length;
          return (
            <button
              key={l.id}
              type="button"
              onClick={() => setLang(l.id)}
              className={`h-8 px-4 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                active
                  ? 'border border-blue-500 text-blue-700 dark:text-blue-300 bg-blue-50/70 dark:bg-blue-950/50'
                  : 'border border-transparent text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
              }`}
            >
              {l.label}
              {cnt > 0 && <span className="ml-1.5 text-[10px] font-mono tabular-nums opacity-75">({cnt})</span>}
            </button>
          );
        })}
      </div>

      {/* Main Card */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        {/* Toolbar */}
        <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={openCreateModal}
              className="h-8 px-3.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium inline-flex items-center gap-1.5"
            >
              <Plus className="w-3.5 h-3.5" />
              新建 {currentLangMeta.label} 运行环境
            </button>
            <button
              type="button"
              onClick={() => setExtModalOpen(true)}
              className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
            >
              <Puzzle className="w-3.5 h-3.5" />
              扩展模板
            </button>
            <button
              type="button"
              onClick={() => void handleCleanCache()}
              disabled={busy === 'clean-cache'}
              className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
            >
              <Sparkles className="w-3.5 h-3.5" />
              {busy === 'clean-cache' ? '清理中...' : '清理构建缓存'}
            </button>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void loadData()}
              disabled={loading}
              title="刷新"
              className="h-8 w-8 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center justify-center text-slate-600 dark:text-slate-300"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
            <select
              value={autoRefreshSec}
              onChange={(e) => setAutoRefreshSec(Number(e.target.value))}
              className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs text-slate-600 dark:text-slate-300"
            >
              <option value={0}>不自动刷新</option>
              <option value={5}>每 5 秒刷新</option>
              <option value={15}>每 15 秒刷新</option>
              <option value={30}>每 30 秒刷新</option>
            </select>
          </div>
        </div>

        {/* Table */}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs whitespace-nowrap">
            <thead className="bg-slate-50/70 dark:bg-slate-950/50 border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
              <tr>
                <th className="py-2.5 px-4 font-medium">名称 / 模式</th>
                <th className="py-2.5 px-3 font-medium">版本与镜像</th>
                <th className="py-2.5 px-3 font-medium">上游接入地址</th>
                <th className="py-2.5 px-3 font-medium">关联站点</th>
                <th className="py-2.5 px-3 font-medium">目录</th>
                <th className="py-2.5 px-3 font-medium">状态</th>
                <th className="py-2.5 px-3 font-medium">备注</th>
                <th className="py-2.5 px-4 font-medium text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {paged.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-16 text-center text-slate-400">
                    {loading ? '加载中...' : `暂无 ${currentLangMeta.label} 运行环境，点击左上角「新建」定义一个即可在新增网站时直接选择`}
                  </td>
                </tr>
              ) : (
                paged.map((rt) => {
                  const boundSites = sitesByRuntime.get(rt.id) || [];
                  const modeKey = rt.runtimeMode || (rt.language === 'php' ? 'traditional' : 'async');
                  const upstream = rt.upstreamAddress || computeDefaultUpstream(rt.language, modeKey, rt.port || '');
                  return (
                    <tr key={rt.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                      <td className="py-3 px-4">
                        <div className="font-semibold text-slate-900 dark:text-white">{rt.name}</div>
                        <div className="text-[11px] text-slate-500 mt-0.5">
                          {RUNTIME_MODE_LABEL[modeKey] || modeKey}
                          {rt.extensions && rt.extensions.length > 0 && ` · ${rt.extensions.length} 扩展`}
                        </div>
                      </td>
                      <td className="py-3 px-3">
                        <div className="font-mono text-slate-800 dark:text-slate-200 tabular-nums">v{rt.version}</div>
                        <div className="font-mono text-[11px] text-slate-400 max-w-[190px] truncate" title={rt.image}>
                          {rt.image}
                        </div>
                      </td>
                      <td className="py-3 px-3">
                        <div className="font-mono text-slate-700 dark:text-slate-200 tabular-nums">{upstream}</div>
                        {rt.runCommand && (
                          <div className="font-mono text-[10px] text-slate-400 max-w-[180px] truncate" title={rt.runCommand}>
                            $ {rt.runCommand}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-3">
                        {boundSites.length > 0 ? (
                          <span
                            className="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400 font-medium tabular-nums"
                            title={boundSites.map((s) => s.primaryDomain).join('\n')}
                          >
                            <Globe className="w-3 h-3" />
                            {boundSites.length} 个站点
                          </span>
                        ) : (
                          <span className="text-slate-400">未绑定</span>
                        )}
                      </td>
                      <td className="py-3 px-3">
                        <button
                          type="button"
                          onClick={() => openDir(rt.directory)}
                          className="inline-flex items-center gap-1 font-mono text-blue-600 dark:text-blue-400 hover:underline max-w-[170px] truncate"
                          title={rt.directory}
                        >
                          <FolderOpen className="w-3.5 h-3.5 shrink-0" />
                          <span className="truncate">{rt.directory}</span>
                        </button>
                      </td>
                      <td className="py-3 px-3">
                        <span
                          className={`font-medium ${
                            rt.status === 'running'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : rt.status === 'building'
                              ? 'text-amber-600 dark:text-amber-400'
                              : rt.status === 'error'
                              ? 'text-rose-600 dark:text-rose-400'
                              : 'text-slate-400'
                          }`}
                        >
                          ● {rt.status === 'running' ? '运行中' : rt.status === 'building' ? '构建中' : rt.status === 'error' ? '异常' : '已停止'}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-500 max-w-[140px] truncate" title={rt.remark}>
                        {rt.remark || '-'}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => openEditModal(rt)}
                            title="编辑配置"
                            className="p-1.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300"
                          >
                            <Pencil className="w-3 h-3" />
                          </button>
                          <button
                            type="button"
                            onClick={() => setLogTarget(rt)}
                            title="查看日志"
                            className="p-1.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300"
                          >
                            <FileText className="w-3 h-3" />
                          </button>
                          {rt.status === 'running' ? (
                            <button
                              type="button"
                              onClick={() => void handleAction(rt, 'stop')}
                              title="停止"
                              className="p-1.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              <Square className="w-3 h-3" />
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => void handleAction(rt, 'start')}
                              title="启动"
                              className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-emerald-600 hover:bg-emerald-50 dark:hover:bg-emerald-950/30"
                            >
                              <Play className="w-3 h-3" />
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => void handleAction(rt, 'restart')}
                            title="重启"
                            className="p-1.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                          >
                            <RotateCw className="w-3 h-3" />
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleAction(rt, 'delete')}
                            title="删除"
                            className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                          >
                            <Trash2 className="w-3 h-3" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Footer Pagination */}
        <div className="px-4 py-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-end gap-3 text-xs text-slate-500">
          <span className="tabular-nums">共 {filtered.length} 条</span>
          <select
            value={pageSize}
            onChange={(e) => setPageSize(Number(e.target.value))}
            className="h-7 px-2 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs"
          >
            <option value={20}>20/页</option>
            <option value={50}>50/页</option>
          </select>
          <div className="inline-flex items-center gap-1">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="h-7 w-7 rounded border border-slate-200 dark:border-slate-700 inline-flex items-center justify-center disabled:opacity-40"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
            </button>
            <span className="px-2 font-mono tabular-nums">{page} / {totalPages}</span>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="h-7 w-7 rounded border border-slate-200 dark:border-slate-700 inline-flex items-center justify-center disabled:opacity-40"
            >
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Create / Edit Runtime Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4" onClick={() => setModalOpen(false)}>
          <div
            className="w-full max-w-xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                {editingId ? '编辑' : '新建'} {currentLangMeta.label} 运行环境
              </h3>
              <button type="button" onClick={() => setModalOpen(false)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3.5 text-xs max-h-[75vh] overflow-y-auto">
              {/* Quick version presets */}
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1.5">快速选择官方版本预设</label>
                <div className="flex flex-wrap gap-1.5">
                  {currentLangMeta.presets.map((p) => {
                    const selected = form.version === p.version && form.image === p.image;
                    return (
                      <button
                        key={`${p.version}-${p.image}`}
                        type="button"
                        onClick={() => applyVersionPreset(p)}
                        className={`h-7 px-2.5 rounded-md border font-mono text-[11px] transition-colors ${
                          selected
                            ? 'border-blue-500 bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300 font-medium'
                            : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                        }`}
                      >
                        {currentLangMeta.label} {p.version}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">
                    <span className="text-rose-500 mr-0.5">*</span>环境名称
                  </label>
                  <input
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">接入模式</label>
                  {lang === 'php' ? (
                    <select
                      value={form.runtimeMode}
                      onChange={(e) => {
                        const mode = e.target.value as 'traditional' | 'swoole' | 'thinkphp' | 'async';
                        const port = mode === 'traditional' ? '9000' : mode === 'swoole' ? '9501' : '8000';
                        setForm({
                          ...form,
                          runtimeMode: mode,
                          port,
                          upstreamAddress: computeDefaultUpstream(lang, mode, port),
                        });
                      }}
                      className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                    >
                      <option value="traditional">PHP-FPM（传统 FastCGI）</option>
                      <option value="swoole">Swoole（常驻内存反代）</option>
                      <option value="thinkphp">ThinkPHP（常驻异步反代）</option>
                      <option value="async">自定义 HTTP 常驻进程</option>
                    </select>
                  ) : (
                    <input
                      value="常驻进程反代 (Reverse Proxy)"
                      disabled
                      className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-slate-900 text-slate-500"
                    />
                  )}
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">版本号</label>
                  <input
                    value={form.version}
                    onChange={(e) => setForm({ ...form, version: e.target.value })}
                    className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">监听端口</label>
                  <input
                    value={form.port}
                    onChange={(e) => {
                      const nextPort = e.target.value;
                      setForm({
                        ...form,
                        port: nextPort,
                        upstreamAddress: computeDefaultUpstream(lang, form.runtimeMode, nextPort),
                      });
                    }}
                    className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">来源</label>
                  <select
                    value={form.source}
                    onChange={(e) => setForm({ ...form, source: e.target.value })}
                    className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                  >
                    <option value="appstore">应用商店</option>
                    <option value="build">自定义构建</option>
                    <option value="local">本地镜像</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">
                  默认上游接入地址（新增网站选择该环境时自动继承）
                </label>
                <input
                  value={form.upstreamAddress}
                  onChange={(e) => setForm({ ...form, upstreamAddress: e.target.value })}
                  placeholder={lang === 'php' && form.runtimeMode === 'traditional' ? '127.0.0.1:9000' : 'http://127.0.0.1:3000'}
                  className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                />
              </div>

              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">容器镜像</label>
                <input
                  value={form.image}
                  onChange={(e) => setForm({ ...form, image: e.target.value })}
                  className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                />
              </div>

              {!editingId && (
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">单目录挂载路径</label>
                  <input
                    value={form.directory}
                    onChange={(e) => setForm({ ...form, directory: e.target.value })}
                    className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
              )}

              {!(lang === 'php' && form.runtimeMode === 'traditional') && (
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">默认启动命令（可选）</label>
                  <input
                    value={form.runCommand}
                    onChange={(e) => setForm({ ...form, runCommand: e.target.value })}
                    placeholder={currentLangMeta.defaultRunCmd || '例如 npm run start'}
                    className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
              )}

              {lang === 'php' && (
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">PHP 扩展列表（逗号分隔）</label>
                  <input
                    value={form.extensionsRaw}
                    onChange={(e) => setForm({ ...form, extensionsRaw: e.target.value })}
                    placeholder="bcmath, gd, pdo_mysql, redis, opcache"
                    className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
              )}

              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">备注</label>
                <input
                  value={form.remark}
                  onChange={(e) => setForm({ ...form, remark: e.target.value })}
                  placeholder="例如 WordPress / Laravel 共享环境"
                  className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                />
              </div>
            </div>
            <div className="px-5 py-3 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 text-xs"
              >
                取消
              </button>
              <button
                type="button"
                disabled={busy === 'save'}
                onClick={() => void handleSave()}
                className="h-8 px-4 rounded-md bg-blue-600 text-white hover:bg-blue-500 text-xs font-medium disabled:opacity-50"
              >
                {busy === 'save' ? '保存中...' : editingId ? '保存修改' : '确认创建'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Extension Templates Modal */}
      {extModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4" onClick={() => setExtModalOpen(false)}>
          <div
            className="w-full max-w-xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold">扩展模板 · {currentLangMeta.label}</h3>
              <button type="button" onClick={() => setExtModalOpen(false)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-2.5 text-xs max-h-[60vh] overflow-y-auto">
              {langExtTemplates.length === 0 ? (
                <div className="py-8 text-center text-slate-400">当前语言暂无需额外编译扩展模板，创建时直接选择官方镜像版本即可</div>
              ) : (
                langExtTemplates.map((tpl) => (
                  <div
                    key={tpl.id}
                    className="rounded-lg border border-slate-200 dark:border-slate-800 p-3 flex items-start justify-between gap-3"
                  >
                    <div>
                      <div className="font-semibold text-slate-900 dark:text-white">{tpl.name}</div>
                      <div className="text-[11px] text-slate-500 mt-0.5">{tpl.description}</div>
                      <div className="font-mono text-[11px] text-blue-600 dark:text-blue-400 mt-1.5">
                        {tpl.extensions.join(', ')}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setExtModalOpen(false);
                        openCreateModal();
                        setForm((f) => ({ ...f, extensionsRaw: tpl.extensions.join(', ') }));
                      }}
                      className="h-7 px-2.5 rounded-md border border-blue-200 dark:border-blue-800 text-blue-600 dark:text-blue-400 text-[11px] shrink-0"
                    >
                      套用创建
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Logs Modal */}
      {logTarget && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4" onClick={() => setLogTarget(null)}>
          <div
            className="w-full max-w-2xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold">运行日志 · {logTarget.name}</h3>
              <button type="button" onClick={() => setLogTarget(null)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>
            <pre className="p-4 bg-slate-950 text-emerald-300 font-mono text-[11px] leading-relaxed max-h-[60vh] overflow-auto whitespace-pre-wrap">
              {logTarget.logs || `[${logTarget.createdAt}] Container ${logTarget.name} (${logTarget.image}) initialized\n[${logTarget.createdAt}] Listening on port ${logTarget.port || 'default'}\n[status] ${logTarget.status}`}
            </pre>
          </div>
        </div>
      )}
      {confirmDialog}
    </div>
  );
};
