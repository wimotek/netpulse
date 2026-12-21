import React, { useCallback, useEffect, useMemo, useState } from 'react';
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
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type {
  PanelNode,
  RuntimeEnvironmentItem,
  RuntimeExtensionTemplate,
  RuntimeLanguage,
} from '../types';

interface RuntimesViewProps {
  nodeId: string;
  nodes: PanelNode[];
  onChangeNode: (id: string) => void;
  onOpenPathInFiles: (dirPath: string) => void;
  onOpenFloatingFiles?: (dirPath: string, filePath?: string) => void;
}

const LANGUAGES: Array<{ id: RuntimeLanguage; label: string; defaultVersion: string; defaultPort: string; defaultImage: string }> = [
  { id: 'php', label: 'PHP', defaultVersion: '8.3', defaultPort: '9000', defaultImage: 'php:8.3-fpm-alpine' },
  { id: 'java', label: 'Java', defaultVersion: '21', defaultPort: '8080', defaultImage: 'eclipse-temurin:21-jre-alpine' },
  { id: 'node', label: 'Node.js', defaultVersion: '22', defaultPort: '3000', defaultImage: 'node:22-alpine' },
  { id: 'go', label: 'Go', defaultVersion: '1.23', defaultPort: '8080', defaultImage: 'golang:1.23-alpine' },
  { id: 'python', label: 'Python', defaultVersion: '3.12', defaultPort: '8000', defaultImage: 'python:3.12-alpine' },
  { id: 'dotnet', label: '.NET', defaultVersion: '8.0', defaultPort: '5000', defaultImage: 'mcr.microsoft.com/dotnet/aspnet:8.0' },
];

export const RuntimesView: React.FC<RuntimesViewProps> = ({
  nodeId,
  nodes,
  onChangeNode,
  onOpenPathInFiles,
  onOpenFloatingFiles,
}) => {
  const [lang, setLang] = useState<RuntimeLanguage>('php');
  const [items, setItems] = useState<RuntimeEnvironmentItem[]>([]);
  const [extTemplates, setExtTemplates] = useState<RuntimeExtensionTemplate[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [autoRefreshSec, setAutoRefreshSec] = useState<number>(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error' | 'info'; msg: string } | null>(null);

  // Create modal
  const [createOpen, setCreateOpen] = useState(false);
  const [form, setForm] = useState({
    name: '',
    source: 'appstore',
    version: '8.3',
    image: 'php:8.3-fpm-alpine',
    directory: '/opt/netpulse/runtimes/php/app-1',
    port: '9000',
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
      const [rtRes, extRes] = await Promise.all([
        apiRequest<{ runtimes?: RuntimeEnvironmentItem[] }>(`/api/panel/runtimes?nodeId=${encodeURIComponent(nodeId)}`),
        apiRequest<{ templates?: RuntimeExtensionTemplate[] }>('/api/panel/runtimes/extensions').catch(() => ({
          templates: [],
        })),
      ]);
      setItems(rtRes.runtimes || []);
      setExtTemplates(extRes.templates || []);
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

  const filtered = useMemo(() => items.filter((i) => i.language === lang), [items, lang]);
  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const paged = useMemo(() => {
    const start = (page - 1) * pageSize;
    return filtered.slice(start, start + pageSize);
  }, [filtered, page, pageSize]);

  const langExtTemplates = useMemo(
    () => extTemplates.filter((t) => t.language === lang),
    [extTemplates, lang]
  );

  const openCreateModal = () => {
    const meta = LANGUAGES.find((l) => l.id === lang) || LANGUAGES[0];
    setForm({
      name: `${lang}-runtime-${filtered.length + 1}`,
      source: 'appstore',
      version: meta.defaultVersion,
      image: meta.defaultImage,
      directory: `/opt/netpulse/runtimes/${lang}/${lang}-runtime-${filtered.length + 1}`,
      port: meta.defaultPort,
      extensionsRaw: lang === 'php' ? 'bcmath, gd, pdo_mysql, redis, opcache' : '',
      remark: '',
    });
    setCreateOpen(true);
  };

  const handleCreate = async () => {
    if (!form.name.trim()) {
      setFeedback({ type: 'error', msg: '请输入运行环境名称' });
      return;
    }
    setBusy('create');
    try {
      const extensions = form.extensionsRaw
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      await apiRequest('/api/panel/runtimes', {
        method: 'POST',
        body: JSON.stringify({
          nodeId,
          language: lang,
          name: form.name.trim(),
          source: form.source,
          version: form.version.trim(),
          image: form.image.trim(),
          directory: form.directory.trim(),
          port: form.port.trim(),
          extensions,
          remark: form.remark.trim(),
        }),
      });
      setFeedback({ type: 'success', msg: `运行环境 ${form.name.trim()} 已创建并启动` });
      setCreateOpen(false);
      await loadData();
    } catch (err) {
      setFeedback({ type: 'error', msg: err instanceof Error ? err.message : '创建运行环境失败' });
    } finally {
      setBusy(null);
    }
  };

  const handleAction = async (rt: RuntimeEnvironmentItem, action: 'start' | 'stop' | 'restart' | 'delete') => {
    if (action === 'delete' && !window.confirm(`确认删除运行环境「${rt.name}」？`)) return;
    setBusy(`${action}-${rt.id}`);
    try {
      if (action === 'delete') {
        await apiRequest(`/api/panel/runtimes/${encodeURIComponent(rt.id)}`, { method: 'DELETE' });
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
            1Panel 风格多语言运行环境管理（PHP / Java / Node.js / Go / Python / .NET），支持扩展模板与构建缓存清理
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

      {feedback && (
        <div
          className={`flex items-center justify-between gap-3 px-4 py-2 rounded-md border text-xs ${
            feedback.type === 'error'
              ? 'bg-rose-50 dark:bg-rose-950/40 border-rose-200 dark:border-rose-900 text-rose-700 dark:text-rose-300'
              : feedback.type === 'success'
              ? 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-900 text-emerald-700 dark:text-emerald-300'
              : 'bg-blue-50 dark:bg-blue-950/40 border-blue-200 dark:border-blue-900 text-blue-700 dark:text-blue-300'
          }`}
        >
          <span>{feedback.msg}</span>
          <button type="button" onClick={() => setFeedback(null)} className="opacity-70 hover:opacity-100">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Language Tabs (matching 1Panel screenshot: PHP | Java | Node.js | Go | Python | .NET) */}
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
              {cnt > 0 && <span className="ml-1.5 text-[10px] opacity-75">({cnt})</span>}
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
              创建
            </button>
            <button
              type="button"
              onClick={() => setExtModalOpen(true)}
              className="h-8 px-3 rounded-md border border-blue-200 dark:border-blue-800 text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/40 text-xs font-medium inline-flex items-center gap-1.5"
            >
              <Puzzle className="w-3.5 h-3.5" />
              扩展模板
            </button>
            <button
              type="button"
              onClick={() => void handleCleanCache()}
              disabled={busy === 'clean-cache'}
              className="h-8 px-3 rounded-md border border-blue-200 dark:border-blue-800 text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/40 text-xs font-medium inline-flex items-center gap-1.5"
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

        {/* Table matching 1Panel columns */}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs whitespace-nowrap">
            <thead className="bg-slate-50/70 dark:bg-slate-950/50 border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
              <tr>
                <th className="py-2.5 px-4 font-medium">名称</th>
                <th className="py-2.5 px-3 font-medium">目录</th>
                <th className="py-2.5 px-3 font-medium">来源</th>
                <th className="py-2.5 px-3 font-medium">版本</th>
                <th className="py-2.5 px-3 font-medium">镜像</th>
                <th className="py-2.5 px-3 font-medium">端口</th>
                <th className="py-2.5 px-3 font-medium">状态</th>
                <th className="py-2.5 px-3 font-medium">日志</th>
                <th className="py-2.5 px-3 font-medium">备注</th>
                <th className="py-2.5 px-3 font-medium">日期</th>
                <th className="py-2.5 px-4 font-medium text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {paged.length === 0 ? (
                <tr>
                  <td colSpan={11} className="py-16 text-center text-slate-400">
                    {loading ? '加载中...' : '暂无数据'}
                  </td>
                </tr>
              ) : (
                paged.map((rt) => (
                  <tr key={rt.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="py-3 px-4 font-semibold text-slate-900 dark:text-white">{rt.name}</td>
                    <td className="py-3 px-3">
                      <button
                        type="button"
                        onClick={() => openDir(rt.directory)}
                        className="inline-flex items-center gap-1 font-mono text-blue-600 dark:text-blue-400 hover:underline max-w-[180px] truncate"
                      >
                        <FolderOpen className="w-3.5 h-3.5 shrink-0" />
                        <span className="truncate">{rt.directory}</span>
                      </button>
                    </td>
                    <td className="py-3 px-3 text-slate-600 dark:text-slate-300">
                      {rt.source === 'appstore' ? '应用商店' : rt.source === 'build' ? '自定义构建' : '本地镜像'}
                    </td>
                    <td className="py-3 px-3 font-mono text-slate-700 dark:text-slate-200">{rt.version}</td>
                    <td className="py-3 px-3 font-mono text-slate-500 max-w-[180px] truncate">{rt.image}</td>
                    <td className="py-3 px-3 font-mono text-slate-700 dark:text-slate-200">{rt.port || '-'}</td>
                    <td className="py-3 px-3">
                      <span
                        className={`font-medium ${
                          rt.status === 'running'
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : rt.status === 'building'
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-slate-400'
                        }`}
                      >
                        ● {rt.status === 'running' ? '运行中' : rt.status === 'building' ? '构建中' : '已停止'}
                      </span>
                    </td>
                    <td className="py-3 px-3">
                      <button
                        type="button"
                        onClick={() => setLogTarget(rt)}
                        className="text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                      >
                        <FileText className="w-3.5 h-3.5" />
                        查看
                      </button>
                    </td>
                    <td className="py-3 px-3 text-slate-500 max-w-[140px] truncate">{rt.remark || '-'}</td>
                    <td className="py-3 px-3 font-mono text-slate-400 text-[11px]">
                      {new Date(rt.createdAt).toLocaleDateString()}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <div className="inline-flex items-center gap-1">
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
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Footer Pagination */}
        <div className="px-4 py-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-end gap-3 text-xs text-slate-500">
          <span>共 {filtered.length} 条</span>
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
            <span className="px-2 font-mono">{page} / {totalPages}</span>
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

      {/* Create Runtime Modal */}
      {createOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4" onClick={() => setCreateOpen(false)}>
          <div
            className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold">创建 {LANGUAGES.find((l) => l.id === lang)?.label} 运行环境</h3>
              <button type="button" onClick={() => setCreateOpen(false)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">名称</label>
                  <input
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">来源</label>
                  <select
                    value={form.source}
                    onChange={(e) => setForm({ ...form, source: e.target.value })}
                    className="w-full h-8 px-2 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                  >
                    <option value="appstore">应用商店</option>
                    <option value="build">自定义构建</option>
                    <option value="local">本地镜像</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">版本</label>
                  <input
                    value={form.version}
                    onChange={(e) => setForm({ ...form, version: e.target.value })}
                    className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">监听端口</label>
                  <input
                    value={form.port}
                    onChange={(e) => setForm({ ...form, port: e.target.value })}
                    className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">容器镜像</label>
                <input
                  value={form.image}
                  onChange={(e) => setForm({ ...form, image: e.target.value })}
                  className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">单目录路径</label>
                <input
                  value={form.directory}
                  onChange={(e) => setForm({ ...form, directory: e.target.value })}
                  className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                />
              </div>
              {lang === 'php' && (
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">PHP 扩展列表（逗号分隔）</label>
                  <input
                    value={form.extensionsRaw}
                    onChange={(e) => setForm({ ...form, extensionsRaw: e.target.value })}
                    placeholder="bcmath, gd, pdo_mysql, redis, swoole"
                    className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
              )}
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">备注</label>
                <input
                  value={form.remark}
                  onChange={(e) => setForm({ ...form, remark: e.target.value })}
                  placeholder="可选说明"
                  className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                />
              </div>
            </div>
            <div className="px-5 py-3 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-2">
              <button type="button" onClick={() => setCreateOpen(false)} className="h-8 px-3 rounded border border-slate-200 dark:border-slate-700 text-xs">
                取消
              </button>
              <button
                type="button"
                disabled={busy === 'create'}
                onClick={() => void handleCreate()}
                className="h-8 px-4 rounded bg-blue-600 text-white hover:bg-blue-500 text-xs font-medium"
              >
                {busy === 'create' ? '创建中...' : '确认创建'}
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
              <h3 className="text-sm font-semibold">扩展模板 · {LANGUAGES.find((l) => l.id === lang)?.label}</h3>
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
                      className="h-7 px-2.5 rounded border border-blue-200 dark:border-blue-800 text-blue-600 dark:text-blue-400 text-[11px] shrink-0"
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
    </div>
  );
};
