import React, { useState } from 'react';
import {
  Plus,
  Trash2,
  Edit3,
  Settings as SettingsIcon,
  Check,
  ExternalLink,
  PlugZap,
  X,
  Save,
  FileCode2,
  Store,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type {
  AppStoreTemplate,
  ComposeTemplateItem,
  DockerDaemonSettings,
  DockerRepositoryItem,
} from '../types';

// ==================== REPOSITORIES PANEL ====================

interface RepositoriesPanelProps {
  nodeId: string;
  repos: DockerRepositoryItem[];
  onReload: () => Promise<void>;
  onFeedback: (msg: string) => void;
}

const REPO_TYPE_OPTIONS = [
  { value: 'dockerhub', label: 'Docker Hub', url: 'https://index.docker.io/v1/' },
  { value: 'ghcr', label: 'GitHub Container Registry (GHCR)', url: 'https://ghcr.io' },
  { value: 'aliyun', label: '阿里云容器镜像服务 (ACR)', url: 'https://registry.cn-hangzhou.aliyuncs.com' },
  { value: 'harbor', label: 'Harbor 私有仓库', url: 'https://harbor.example.com' },
  { value: 'quay', label: 'Quay.io', url: 'https://quay.io' },
  { value: 'custom', label: '自定义镜像仓库', url: '' },
];

export const RepositoriesPanel: React.FC<RepositoriesPanelProps> = ({ nodeId, repos, onReload, onFeedback }) => {
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<{
    id: string;
    name: string;
    type: string;
    url: string;
    namespace: string;
    authRequired: boolean;
    username: string;
    password: string;
    isDefault: boolean;
    enabled: boolean;
    remark: string;
  } | null>(null);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing || !editing.name.trim() || !editing.url.trim()) return;
    setBusy(true);
    try {
      if (editing.id) {
        await apiRequest(`/api/panel/docker/repos/${encodeURIComponent(editing.id)}`, {
          method: 'PUT',
          body: JSON.stringify({ nodeId, ...editing, password: editing.password || undefined }),
        });
        onFeedback(`已更新镜像仓库：${editing.name}`);
      } else {
        await apiRequest('/api/panel/docker/repos', {
          method: 'POST',
          body: JSON.stringify({ nodeId, ...editing }),
        });
        onFeedback(`已添加镜像仓库：${editing.name}`);
      }
      setEditing(null);
      await onReload();
    } catch (err) {
      onFeedback(err instanceof Error ? err.message : '保存仓库失败');
    } finally {
      setBusy(false);
    }
  };

  const handleTest = async (repo: DockerRepositoryItem) => {
    setBusy(true);
    try {
      const res = await apiRequest<{ message?: string }>(`/api/panel/docker/repos/${encodeURIComponent(repo.id)}/test`, {
        method: 'POST',
        body: JSON.stringify({ nodeId }),
      });
      onFeedback(res.message || `仓库 ${repo.name} 连通性测试成功`);
      await onReload();
    } catch (err) {
      onFeedback(err instanceof Error ? err.message : '仓库连通性测试失败');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (repo: DockerRepositoryItem) => {
    setBusy(true);
    try {
      await apiRequest(`/api/panel/docker/repos/${encodeURIComponent(repo.id)}`, { method: 'DELETE' });
      onFeedback(`已删除镜像仓库：${repo.name}`);
      await onReload();
    } catch (err) {
      onFeedback(err instanceof Error ? err.message : '删除仓库失败');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs text-slate-500 dark:text-slate-400">
          管理私有与公有 Docker 镜像仓库（Docker Hub / GHCR / Harbor / 阿里云 ACR），凭证加密保存
        </div>
        <button
          type="button"
          onClick={() =>
            setEditing({
              id: '',
              name: '',
              type: 'dockerhub',
              url: 'https://index.docker.io/v1/',
              namespace: '',
              authRequired: false,
              username: '',
              password: '',
              isDefault: false,
              enabled: true,
              remark: '',
            })
          }
          className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
        >
          <Plus className="w-3.5 h-3.5" /> 添加仓库
        </button>
      </div>

      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
            <tr>
              <th className="py-2.5 px-4 font-medium">仓库名称</th>
              <th className="py-2.5 px-3 font-medium">类型</th>
              <th className="py-2.5 px-3 font-medium">仓库地址</th>
              <th className="py-2.5 px-3 font-medium">认证账号</th>
              <th className="py-2.5 px-3 font-medium">状态</th>
              <th className="py-2.5 px-4 font-medium text-right">操作</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {repos.map((r) => (
              <tr key={r.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                <td className="py-2.5 px-4">
                  <div className="font-semibold flex items-center gap-1.5">
                    {r.name}
                    {r.isDefault && (
                      <span className="px-1.5 py-0.5 rounded bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300 text-[10px]">
                        默认
                      </span>
                    )}
                  </div>
                  {r.remark && <div className="text-[11px] text-slate-400">{r.remark}</div>}
                </td>
                <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-300">{r.type}</td>
                <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-300 max-w-[260px] truncate" title={r.url}>
                  {r.url}
                </td>
                <td className="py-2.5 px-3 font-mono text-slate-500">
                  {r.authRequired ? r.username || '已配置' : '匿名拉取'}
                </td>
                <td className="py-2.5 px-3 whitespace-nowrap">
                  <span className={r.enabled ? 'text-emerald-600 dark:text-emerald-400 font-medium' : 'text-slate-400'}>
                    {r.status === 'online' ? '连通正常' : r.status === 'error' ? '连接异常' : r.enabled ? '已启用' : '已禁用'}
                  </span>
                </td>
                <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleTest(r)}
                    className="text-emerald-600 dark:text-emerald-400 hover:underline inline-flex items-center gap-0.5"
                  >
                    <PlugZap className="w-3 h-3" /> 测试
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setEditing({
                        id: r.id,
                        name: r.name,
                        type: r.type,
                        url: r.url,
                        namespace: r.namespace || '',
                        authRequired: Boolean(r.authRequired),
                        username: r.username || '',
                        password: '',
                        isDefault: Boolean(r.isDefault),
                        enabled: r.enabled,
                        remark: r.remark || '',
                      })
                    }
                    className="text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-0.5"
                  >
                    <Edit3 className="w-3 h-3" /> 编辑
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleDelete(r)}
                    className="text-red-600 dark:text-red-400 hover:underline inline-flex items-center gap-0.5"
                  >
                    <Trash2 className="w-3 h-3" /> 删除
                  </button>
                </td>
              </tr>
            ))}
            {repos.length === 0 && (
              <tr>
                <td colSpan={6} className="py-10 text-center text-slate-400">
                  暂无配置的镜像仓库，点击右上角「添加仓库」开始管理
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {editing && (
        <div className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4">
          <form
            onSubmit={handleSave}
            className="w-full max-w-lg rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3.5 text-xs"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">{editing.id ? '编辑镜像仓库' : '添加镜像仓库'}</h3>
              <button type="button" onClick={() => setEditing(null)} className="text-slate-400 hover:text-slate-700"><X className="w-4 h-4" /></button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">仓库名称 *</label>
                <input
                  required
                  value={editing.name}
                  onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                  placeholder="例如：公司 Harbor"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">仓库类型</label>
                <select
                  value={editing.type}
                  onChange={(e) => {
                    const meta = REPO_TYPE_OPTIONS.find((o) => o.value === e.target.value);
                    setEditing({
                      ...editing,
                      type: e.target.value,
                      url: editing.id ? editing.url : meta?.url || editing.url,
                    });
                  }}
                  className="w-full h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  {REPO_TYPE_OPTIONS.map((o) => (
                    <option key={o.value} value={o.value}>{o.label}</option>
                  ))}
                </select>
              </div>
            </div>
            <div>
              <label className="block text-slate-500 mb-1">仓库 URL *</label>
              <input
                required
                value={editing.url}
                onChange={(e) => setEditing({ ...editing, url: e.target.value })}
                placeholder="https://ghcr.io"
                className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">命名空间（可选）</label>
                <input
                  value={editing.namespace}
                  onChange={(e) => setEditing({ ...editing, namespace: e.target.value })}
                  placeholder="wimotek"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">备注</label>
                <input
                  value={editing.remark}
                  onChange={(e) => setEditing({ ...editing, remark: e.target.value })}
                  placeholder="内部镜像源"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
            </div>
            <div className="flex flex-wrap gap-4 pt-1">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={editing.authRequired}
                  onChange={(e) => setEditing({ ...editing, authRequired: e.target.checked })}
                  className="rounded accent-blue-600"
                />
                <span>需要登录认证</span>
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={editing.isDefault}
                  onChange={(e) => setEditing({ ...editing, isDefault: e.target.checked })}
                  className="rounded accent-blue-600"
                />
                <span>设为默认仓库</span>
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={editing.enabled}
                  onChange={(e) => setEditing({ ...editing, enabled: e.target.checked })}
                  className="rounded accent-blue-600"
                />
                <span>启用</span>
              </label>
            </div>
            {editing.authRequired && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                <div>
                  <label className="block text-slate-500 mb-1">用户名</label>
                  <input
                    value={editing.username}
                    onChange={(e) => setEditing({ ...editing, username: e.target.value })}
                    className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">密码 / Access Token</label>
                  <input
                    type="password"
                    value={editing.password}
                    onChange={(e) => setEditing({ ...editing, password: e.target.value })}
                    placeholder={editing.id ? '留空保持原凭证' : '输入密码或 PAT'}
                    className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              </div>
            )}
            <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
              <button type="button" onClick={() => setEditing(null)} className="h-9 px-4 rounded-md border border-slate-200 dark:border-slate-700 font-medium">
                取消
              </button>
              <button type="submit" disabled={busy} className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 text-white font-medium">
                {busy ? '保存中...' : '保存仓库'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};

// ==================== COMPOSE TEMPLATES PANEL (USER-CREATED + BUILT-IN) ====================

interface ComposeTemplatesPanelProps {
  nodeId: string;
  templates: ComposeTemplateItem[];
  apps: AppStoreTemplate[];
  onReload: () => Promise<void>;
  onFeedback: (msg: string) => void;
  onUseTemplate: (name: string, yaml: string) => void;
}

const DEFAULT_TEMPLATE_YAML = `services:\n  app:\n    image: nginx:alpine\n    restart: unless-stopped\n    ports:\n      - "8080:80"\n    volumes:\n      - ./data:/data\n`;

export const ComposeTemplatesPanel: React.FC<ComposeTemplatesPanelProps> = ({
  nodeId,
  templates,
  apps,
  onReload,
  onFeedback,
  onUseTemplate,
}) => {
  const [busy, setBusy] = useState(false);
  const [subFilter, setSubFilter] = useState<'all' | 'custom' | 'builtin'>('all');
  const [editing, setEditing] = useState<{
    id: string;
    name: string;
    category: string;
    description: string;
    envHint: string;
    composeYaml: string;
  } | null>(null);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing || !editing.name.trim() || !editing.composeYaml.trim()) return;
    setBusy(true);
    try {
      if (editing.id) {
        await apiRequest(`/api/panel/docker/templates/${encodeURIComponent(editing.id)}`, {
          method: 'PUT',
          body: JSON.stringify(editing),
        });
        onFeedback(`已更新 Compose 模板：${editing.name}`);
      } else {
        await apiRequest('/api/panel/docker/templates', {
          method: 'POST',
          body: JSON.stringify(editing),
        });
        onFeedback(`已创建自定义 Compose 模板：${editing.name}`);
      }
      setEditing(null);
      await onReload();
    } catch (err) {
      onFeedback(err instanceof Error ? err.message : '保存模板失败');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (tpl: ComposeTemplateItem) => {
    setBusy(true);
    try {
      await apiRequest(`/api/panel/docker/templates/${encodeURIComponent(tpl.id)}`, { method: 'DELETE' });
      onFeedback(`已删除模板：${tpl.name}`);
      await onReload();
    } catch (err) {
      onFeedback(err instanceof Error ? err.message : '删除模板失败');
    } finally {
      setBusy(false);
    }
  };

  const handleDeploy = async (name: string, composeYaml: string) => {
    setBusy(true);
    onFeedback(`正在基于模板 ${name} 部署编排...`);
    try {
      await apiRequest('/api/panel/stacks', {
        method: 'POST',
        body: JSON.stringify({
          nodeId,
          name: name.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-|-$/g, '') || `stack-${Date.now()}`,
          composeYaml,
          deployNow: true,
        }),
      });
      onFeedback(`模板 ${name} 已部署启动`);
      await onReload();
    } catch (err) {
      onFeedback(err instanceof Error ? err.message : '部署失败');
    } finally {
      setBusy(false);
    }
  };

  const mergedApps = apps.map((a) => ({
    id: `app-${a.id}`,
    name: a.name,
    category: a.category,
    description: a.description,
    composeYaml: a.composeTemplate,
    envHint: a.singleMountSummary,
    builtin: true,
    createdBy: '系统内置',
  }));

  const showCustom = subFilter === 'all' || subFilter === 'custom';
  const showBuiltin = subFilter === 'all' || subFilter === 'builtin';

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex items-center p-0.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-100/70 dark:bg-slate-900 text-xs">
          {([
            { id: 'all', label: `全部模板 (${templates.length + mergedApps.length})` },
            { id: 'custom', label: `用户自定义 (${templates.length})` },
            { id: 'builtin', label: `内置应用模板 (${mergedApps.length})` },
          ] as const).map((it) => (
            <button
              key={it.id}
              type="button"
              onClick={() => setSubFilter(it.id)}
              className={`px-2.5 py-1 rounded font-medium ${
                subFilter === it.id
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              {it.label}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={() =>
            setEditing({
              id: '',
              name: '',
              category: '自定义',
              description: '',
              envHint: '',
              composeYaml: DEFAULT_TEMPLATE_YAML,
            })
          }
          className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
        >
          <Plus className="w-3.5 h-3.5" /> 创建 Compose 模板
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {showCustom &&
          templates.map((tpl) => (
            <div key={tpl.id} className="rounded-lg border border-blue-200/80 dark:border-blue-900/50 bg-white dark:bg-slate-900 p-4 flex flex-col justify-between gap-3">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-sm flex items-center gap-1.5">
                    <FileCode2 className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                    {tpl.name}
                  </span>
                  <span className="text-[10px] px-1.5 py-0.5 rounded bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300 font-medium">
                    自定义 · {tpl.category || '通用'}
                  </span>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1.5 leading-relaxed">
                  {tpl.description || '用户自定义 Docker Compose 编排模板'}
                </p>
                {tpl.envHint && (
                  <div className="mt-2 text-[11px] font-mono text-slate-400 truncate">{tpl.envHint}</div>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-100 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => onUseTemplate(tpl.name, tpl.composeYaml)}
                  className="flex-1 h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium"
                >
                  编排部署
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleDeploy(tpl.name, tpl.composeYaml)}
                  className="flex-1 h-8 px-2.5 rounded bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium"
                >
                  一键启动
                </button>
                <button
                  type="button"
                  onClick={() =>
                    setEditing({
                      id: tpl.id,
                      name: tpl.name,
                      category: tpl.category || '自定义',
                      description: tpl.description || '',
                      envHint: tpl.envHint || '',
                      composeYaml: tpl.composeYaml,
                    })
                  }
                  title="编辑模板"
                  className="h-8 w-8 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center justify-center text-slate-600 dark:text-slate-300"
                >
                  <Edit3 className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleDelete(tpl)}
                  title="删除模板"
                  className="h-8 w-8 rounded border border-red-200 dark:border-red-900/60 hover:bg-red-50 dark:hover:bg-red-950/30 inline-flex items-center justify-center text-red-600"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          ))}

        {showBuiltin &&
          mergedApps.map((app) => (
            <div key={app.id} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex flex-col justify-between gap-3">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-sm flex items-center gap-1.5">
                    <Store className="w-4 h-4 text-slate-400" />
                    {app.name}
                  </span>
                  <span className="text-[11px] font-mono text-slate-500">{app.category}</span>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1.5 leading-relaxed">{app.description}</p>
                <div className="mt-2 text-[11px] font-mono text-slate-400 truncate">{app.envHint}</div>
              </div>
              <div className="flex items-center gap-2 pt-2 border-t border-slate-100 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => onUseTemplate(app.name, app.composeYaml)}
                  className="flex-1 h-8 px-3 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium"
                >
                  自定义参数
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleDeploy(app.name, app.composeYaml)}
                  className="flex-1 h-8 px-3 rounded bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium"
                >
                  一键部署
                </button>
              </div>
            </div>
          ))}
      </div>

      {editing && (
        <div className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4">
          <form
            onSubmit={handleSave}
            className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3.5 text-xs"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">{editing.id ? `编辑 Compose 模板：${editing.name}` : '创建自定义 Compose 模板'}</h3>
              <button type="button" onClick={() => setEditing(null)} className="text-slate-400 hover:text-slate-700"><X className="w-4 h-4" /></button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">模板名称 *</label>
                <input
                  required
                  value={editing.name}
                  onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                  placeholder="例如：my-webapp-stack"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">分类</label>
                <input
                  value={editing.category}
                  onChange={(e) => setEditing({ ...editing, category: e.target.value })}
                  placeholder="Web / 数据库 / 监控 / 工具"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">模板说明</label>
                <input
                  value={editing.description}
                  onChange={(e) => setEditing({ ...editing, description: e.target.value })}
                  placeholder="简要说明用途与默认端口"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">挂载 / 环境提示（可选）</label>
                <input
                  value={editing.envHint}
                  onChange={(e) => setEditing({ ...editing, envHint: e.target.value })}
                  placeholder="./data:/data · PORT=8080"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
            </div>
            <div>
              <label className="block text-slate-500 mb-1">docker-compose.yml *</label>
              <textarea
                required
                rows={12}
                value={editing.composeYaml}
                onChange={(e) => setEditing({ ...editing, composeYaml: e.target.value })}
                className="w-full p-3 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-950 text-slate-100 font-mono text-xs leading-relaxed"
              />
            </div>
            <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
              <button type="button" onClick={() => setEditing(null)} className="h-9 px-4 rounded-md border border-slate-200 dark:border-slate-700 font-medium">
                取消
              </button>
              <button type="submit" disabled={busy} className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 text-white font-medium inline-flex items-center gap-1.5">
                <Save className="w-3.5 h-3.5" />
                {busy ? '保存中...' : '保存模板'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};

// ==================== DOCKER SETTINGS PANEL (MATCHING SCREENSHOT) ====================

interface DockerSettingsPanelProps {
  nodeId: string;
  settings: DockerDaemonSettings;
  onChange: (next: DockerDaemonSettings) => void;
  onReload: () => Promise<void>;
  onFeedback: (msg: string) => void;
}

const ToggleSwitch: React.FC<{ checked: boolean; onChange: (val: boolean) => void; disabled?: boolean }> = ({
  checked,
  onChange,
  disabled,
}) => (
  <button
    type="button"
    role="switch"
    aria-checked={checked}
    disabled={disabled}
    onClick={() => onChange(!checked)}
    className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors disabled:opacity-50 ${
      checked ? 'bg-blue-600' : 'bg-slate-200 dark:bg-slate-700'
    }`}
  >
    <span
      className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
        checked ? 'translate-x-4.5' : 'translate-x-0.5'
      }`}
    />
  </button>
);

export const DockerSettingsPanel: React.FC<DockerSettingsPanelProps> = ({
  nodeId,
  settings,
  onChange,
  onReload,
  onFeedback,
}) => {
  const [subTab, setSubTab] = useState<'basic' | 'all'>('basic');
  const [busy, setBusy] = useState(false);
  const [modal, setModal] = useState<{
    field: 'registryMirrors' | 'insecureRegistries' | 'unixSocket' | 'dns' | 'defaultAddressPools';
    title: string;
    value: string;
    hint: string;
  } | null>(null);
  const [rawJsonDraft, setRawJsonDraft] = useState<string>('');

  const saveSettings = async (next: DockerDaemonSettings) => {
    setBusy(true);
    try {
      const res = await apiRequest<{ settings?: DockerDaemonSettings; message?: string }>('/api/panel/docker/settings', {
        method: 'PUT',
        body: JSON.stringify({ nodeId, ...next }),
      });
      if (res.settings) onChange(res.settings);
      else onChange(next);
      onFeedback(res.message || 'Docker 守护进程设置已保存');
    } catch (err) {
      onFeedback(err instanceof Error ? err.message : '保存 Docker 设置失败');
    } finally {
      setBusy(false);
    }
  };

  const serviceAction = async (action: 'start' | 'stop' | 'restart') => {
    setBusy(true);
    onFeedback(`正在执行 Docker 服务 ${action}...`);
    try {
      const res = await apiRequest<{ settings?: DockerDaemonSettings; message?: string }>(`/api/panel/docker/service/${action}`, {
        method: 'POST',
        body: JSON.stringify({ nodeId }),
      });
      if (res.settings) onChange(res.settings);
      onFeedback(res.message || `Docker 服务已完成 ${action}`);
      await onReload();
    } catch (err) {
      onFeedback(err instanceof Error ? err.message : `Docker ${action} 失败`);
    } finally {
      setBusy(false);
    }
  };

  const openListModal = (
    field: 'registryMirrors' | 'insecureRegistries' | 'dns' | 'defaultAddressPools',
    title: string,
    hint: string
  ) => {
    setModal({
      field,
      title,
      hint,
      value: (settings[field] || []).join('\n'),
    });
  };

  const computedDaemonJson = JSON.stringify(
    {
      'registry-mirrors': settings.registryMirrors || [],
      'insecure-registries': settings.insecureRegistries || [],
      ipv6: settings.ipv6,
      iptables: settings.iptables,
      'live-restore': settings.liveRestore,
      'log-driver': settings.logOptionEnabled ? settings.logDriver || 'json-file' : undefined,
      'log-opts': settings.logOptionEnabled
        ? { 'max-size': settings.logMaxSize || '100m', 'max-file': settings.logMaxFile || '3' }
        : undefined,
      'exec-opts': [`native.cgroupdriver=${settings.cgroupDriver || 'cgroupfs'}`],
      'data-root': settings.dataRoot || '/var/lib/docker',
      'storage-driver': settings.storageDriver || undefined,
      dns: (settings.dns || []).length > 0 ? settings.dns : undefined,
      runtimes: settings.nvidiaGpuSupport
        ? { nvidia: { path: 'nvidia-container-runtime', runtimeArgs: [] } }
        : undefined,
    },
    null,
    2
  );

  return (
    <div className="space-y-4">
      {/* Status Bar matching screenshot */}
      <div className="flex flex-wrap items-center gap-2.5 text-xs py-1">
        <span className="px-2.5 py-1 rounded bg-emerald-600 text-white font-semibold">Docker</span>
        <span
          className={`px-2.5 py-1 rounded font-medium ${
            settings.enabled
              ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-900/60'
              : 'bg-slate-100 dark:bg-slate-800 text-slate-500 border border-slate-200 dark:border-slate-700'
          }`}
        >
          {settings.enabled ? (settings.running ? 'Enabled' : 'Stopped') : 'Disabled'}
        </span>
        <span className="px-2.5 py-1 rounded border border-blue-300 dark:border-blue-800 bg-blue-50/70 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300 font-mono">
          Version: {settings.version || '29.1.3'}
        </span>
        <div className="flex items-center gap-2 pl-2">
          {settings.running ? (
            <button
              type="button"
              disabled={busy}
              onClick={() => void serviceAction('stop')}
              className="text-blue-600 dark:text-blue-400 hover:underline font-medium"
            >
              Stop
            </button>
          ) : (
            <button
              type="button"
              disabled={busy}
              onClick={() => void serviceAction('start')}
              className="text-emerald-600 dark:text-emerald-400 hover:underline font-medium"
            >
              Start
            </button>
          )}
          <span className="text-slate-300 dark:text-slate-700">|</span>
          <button
            type="button"
            disabled={busy}
            onClick={() => void serviceAction('restart')}
            className="text-blue-600 dark:text-blue-400 hover:underline font-medium"
          >
            Restart
          </button>
        </div>
      </div>

      {/* Main Card */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-5">
        {/* Basic / All Segmented Switch */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="inline-flex rounded-md border border-slate-200 dark:border-slate-700 overflow-hidden text-xs font-medium">
            <button
              type="button"
              onClick={() => setSubTab('basic')}
              className={`px-4 py-1.5 transition-colors ${
                subTab === 'basic'
                  ? 'bg-blue-600 text-white'
                  : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
              }`}
            >
              Basic
            </button>
            <button
              type="button"
              onClick={() => {
                setSubTab('all');
                setRawJsonDraft(computedDaemonJson);
              }}
              className={`px-4 py-1.5 transition-colors border-l border-slate-200 dark:border-slate-700 ${
                subTab === 'all'
                  ? 'bg-blue-600 text-white'
                  : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
              }`}
            >
              All
            </button>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() => void saveSettings(settings)}
            className="h-8 px-3.5 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-xs font-medium inline-flex items-center gap-1.5"
          >
            <Save className="w-3.5 h-3.5" /> 保存并应用
          </button>
        </div>

        {/* Basic Rows matching screenshot */}
        <div className="max-w-3xl space-y-5 text-xs">
          {/* Registry mirrors */}
          <div className="grid grid-cols-1 sm:grid-cols-[170px_1fr] gap-2 sm:gap-4 items-start">
            <label className="text-slate-700 dark:text-slate-300 font-medium sm:pt-2 sm:text-right">Registry mirrors</label>
            <div className="space-y-1.5">
              <div className="flex rounded-md border border-slate-200 dark:border-slate-700 overflow-hidden">
                <input
                  readOnly
                  value={(settings.registryMirrors || []).length > 0 ? settings.registryMirrors.join(', ') : ''}
                  placeholder="Not set"
                  className="flex-1 h-9 px-3 bg-slate-50 dark:bg-slate-950 font-mono text-slate-600 dark:text-slate-300 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() =>
                    openListModal(
                      'registryMirrors',
                      '配置 Registry mirrors (镜像加速器)',
                      '每行填写一个镜像加速地址，例如：https://docker.m.daocloud.io'
                    )
                  }
                  className="h-9 px-3 border-l border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300 shrink-0"
                >
                  <SettingsIcon className="w-3.5 h-3.5" /> Settings
                </button>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Use registry mirror URLs first for image operations. Leave this empty to disable registry mirrors.{' '}
                <a
                  href="https://docs.docker.com/docker-hub/image-library/mirror/"
                  target="_blank"
                  rel="noreferrer"
                  className="text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-0.5"
                >
                  <ExternalLink className="w-3 h-3" /> Quick access
                </a>
              </p>
            </div>
          </div>

          {/* Insecure registries */}
          <div className="grid grid-cols-1 sm:grid-cols-[170px_1fr] gap-2 sm:gap-4 items-start">
            <label className="text-slate-700 dark:text-slate-300 font-medium sm:pt-2 sm:text-right">Insecure registries</label>
            <div className="flex rounded-md border border-slate-200 dark:border-slate-700 overflow-hidden">
              <input
                readOnly
                value={(settings.insecureRegistries || []).length > 0 ? settings.insecureRegistries.join(', ') : ''}
                placeholder="Not set"
                className="flex-1 h-9 px-3 bg-slate-50 dark:bg-slate-950 font-mono text-slate-600 dark:text-slate-300 focus:outline-none"
              />
              <button
                type="button"
                onClick={() =>
                  openListModal(
                    'insecureRegistries',
                    '配置 Insecure registries (HTTP 私有仓库)',
                    '每行填写一个地址或网段，例如：192.168.1.100:5000'
                  )
                }
                className="h-9 px-3 border-l border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300 shrink-0"
              >
                <SettingsIcon className="w-3.5 h-3.5" /> Settings
              </button>
            </div>
          </div>

          {/* IPv6 */}
          <div className="grid grid-cols-1 sm:grid-cols-[170px_1fr] gap-2 sm:gap-4 items-center">
            <label className="text-slate-700 dark:text-slate-300 font-medium sm:text-right">IPv6</label>
            <div>
              <ToggleSwitch
                checked={settings.ipv6}
                onChange={(val) => onChange({ ...settings, ipv6: val })}
              />
            </div>
          </div>

          {/* Log option */}
          <div className="grid grid-cols-1 sm:grid-cols-[170px_1fr] gap-2 sm:gap-4 items-start">
            <label className="text-slate-700 dark:text-slate-300 font-medium sm:pt-0.5 sm:text-right">Log option</label>
            <div className="space-y-2.5">
              <ToggleSwitch
                checked={settings.logOptionEnabled}
                onChange={(val) => onChange({ ...settings, logOptionEnabled: val })}
              />
              {settings.logOptionEnabled && (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-1">
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">log-driver</label>
                    <select
                      value={settings.logDriver || 'json-file'}
                      onChange={(e) => onChange({ ...settings, logDriver: e.target.value })}
                      className="w-full h-8 px-2 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    >
                      <option value="json-file">json-file</option>
                      <option value="local">local</option>
                      <option value="syslog">syslog</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">max-size</label>
                    <input
                      value={settings.logMaxSize || '100m'}
                      onChange={(e) => onChange({ ...settings, logMaxSize: e.target.value })}
                      className="w-full h-8 px-2 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">max-file</label>
                    <input
                      value={settings.logMaxFile || '3'}
                      onChange={(e) => onChange({ ...settings, logMaxFile: e.target.value })}
                      className="w-full h-8 px-2 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* iptables */}
          <div className="grid grid-cols-1 sm:grid-cols-[170px_1fr] gap-2 sm:gap-4 items-start">
            <label className="text-slate-700 dark:text-slate-300 font-medium sm:pt-0.5 sm:text-right">iptables</label>
            <div className="space-y-1">
              <ToggleSwitch
                checked={settings.iptables}
                onChange={(val) => onChange({ ...settings, iptables: val })}
              />
              <p className="text-[11px] text-slate-400">Automatic configuration of iptables rules for Docker.</p>
            </div>
          </div>

          {/* NVIDIA GPU support */}
          <div className="grid grid-cols-1 sm:grid-cols-[170px_1fr] gap-2 sm:gap-4 items-start">
            <label className="text-slate-700 dark:text-slate-300 font-medium sm:pt-0.5 sm:text-right">NVIDIA GPU support</label>
            <div className="space-y-1">
              <ToggleSwitch
                checked={settings.nvidiaGpuSupport}
                onChange={(val) => onChange({ ...settings, nvidiaGpuSupport: val })}
              />
              <p className="text-[11px] text-slate-400">
                Register the NVIDIA container runtime. Install NVIDIA Container Toolkit first. Assign GPUs to each container separately.
              </p>
            </div>
          </div>

          {/* Live restore */}
          <div className="grid grid-cols-1 sm:grid-cols-[170px_1fr] gap-2 sm:gap-4 items-start">
            <label className="text-slate-700 dark:text-slate-300 font-medium sm:pt-0.5 sm:text-right">Live restore</label>
            <div className="space-y-1">
              <ToggleSwitch
                checked={settings.liveRestore}
                onChange={(val) => onChange({ ...settings, liveRestore: val })}
              />
              <p className="text-[11px] text-slate-400 leading-relaxed">
                By default, when the Docker daemon terminates, it shuts down running containers. You can configure the daemon so that
                containers remain running if the daemon becomes unavailable. This functionality is called live restore.
              </p>
            </div>
          </div>

          {/* Cgroup Driver */}
          <div className="grid grid-cols-1 sm:grid-cols-[170px_1fr] gap-2 sm:gap-4 items-center">
            <label className="text-slate-700 dark:text-slate-300 font-medium sm:text-right">Cgroup Driver</label>
            <div className="flex items-center gap-6">
              {(['cgroupfs', 'systemd'] as const).map((drv) => (
                <label key={drv} className="inline-flex items-center gap-2 cursor-pointer font-mono">
                  <input
                    type="radio"
                    name="cgroupDriver"
                    checked={(settings.cgroupDriver || 'cgroupfs') === drv}
                    onChange={() => onChange({ ...settings, cgroupDriver: drv })}
                    className="accent-blue-600"
                  />
                  <span className={(settings.cgroupDriver || 'cgroupfs') === drv ? 'text-blue-600 dark:text-blue-400 font-medium' : 'text-slate-600 dark:text-slate-300'}>
                    {drv}
                  </span>
                </label>
              ))}
            </div>
          </div>

          {/* Unix domain socket */}
          <div className="grid grid-cols-1 sm:grid-cols-[170px_1fr] gap-2 sm:gap-4 items-start">
            <label className="text-slate-700 dark:text-slate-300 font-medium sm:pt-2 sm:text-right">Unix domain socket</label>
            <div className="space-y-1.5">
              <div className="flex rounded-md border border-slate-200 dark:border-slate-700 overflow-hidden">
                <input
                  readOnly
                  value={settings.unixSocket || 'unix:///var/run/docker.sock'}
                  className="flex-1 h-9 px-3 bg-slate-50 dark:bg-slate-950 font-mono text-slate-600 dark:text-slate-300 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() =>
                    setModal({
                      field: 'unixSocket',
                      title: '配置 Unix domain socket',
                      hint: 'Docker Daemon 通信套接字路径，默认 unix:///var/run/docker.sock',
                      value: settings.unixSocket || 'unix:///var/run/docker.sock',
                    })
                  }
                  className="h-9 px-3 border-l border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300 shrink-0"
                >
                  <SettingsIcon className="w-3.5 h-3.5" /> Settings
                </button>
              </div>
              <p className="text-[11px] text-slate-400">Communication channel between Docker daemon and the client.</p>
            </div>
          </div>

          {/* Extra fields when "All" is selected */}
          {subTab === 'all' && (
            <div className="space-y-5 pt-4 border-t border-slate-200 dark:border-slate-800">
              <div className="grid grid-cols-1 sm:grid-cols-[170px_1fr] gap-2 sm:gap-4 items-center">
                <label className="text-slate-700 dark:text-slate-300 font-medium sm:text-right">Data root</label>
                <input
                  value={settings.dataRoot || '/var/lib/docker'}
                  onChange={(e) => onChange({ ...settings, dataRoot: e.target.value })}
                  className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-[170px_1fr] gap-2 sm:gap-4 items-center">
                <label className="text-slate-700 dark:text-slate-300 font-medium sm:text-right">Storage driver</label>
                <select
                  value={settings.storageDriver || 'overlay2'}
                  onChange={(e) => onChange({ ...settings, storageDriver: e.target.value })}
                  className="h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                >
                  <option value="overlay2">overlay2</option>
                  <option value="btrfs">btrfs</option>
                  <option value="zfs">zfs</option>
                  <option value="vfs">vfs</option>
                </select>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-[170px_1fr] gap-2 sm:gap-4 items-start">
                <label className="text-slate-700 dark:text-slate-300 font-medium sm:pt-2 sm:text-right">DNS servers</label>
                <div className="flex rounded-md border border-slate-200 dark:border-slate-700 overflow-hidden">
                  <input
                    readOnly
                    value={(settings.dns || []).length > 0 ? settings.dns.join(', ') : ''}
                    placeholder="Not set"
                    className="flex-1 h-9 px-3 bg-slate-50 dark:bg-slate-950 font-mono text-slate-600 dark:text-slate-300"
                  />
                  <button
                    type="button"
                    onClick={() => openListModal('dns', '配置容器默认 DNS', '每行填写一个 IP 地址，例如：1.1.1.1')}
                    className="h-9 px-3 border-l border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1.5"
                  >
                    <SettingsIcon className="w-3.5 h-3.5" /> Settings
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-[170px_1fr] gap-2 sm:gap-4 items-start">
                <label className="text-slate-700 dark:text-slate-300 font-medium sm:pt-2 sm:text-right">daemon.json</label>
                <div className="space-y-2">
                  <textarea
                    rows={11}
                    value={rawJsonDraft || computedDaemonJson}
                    onChange={(e) => setRawJsonDraft(e.target.value)}
                    className="w-full p-3 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-950 text-slate-100 font-mono text-[11px] leading-relaxed"
                  />
                  <button
                    type="button"
                    onClick={() => {
                      try {
                        const parsed = JSON.parse(rawJsonDraft || computedDaemonJson) as Record<string, unknown>;
                        const next: DockerDaemonSettings = {
                          ...settings,
                          registryMirrors: Array.isArray(parsed['registry-mirrors']) ? parsed['registry-mirrors'].map(String) : settings.registryMirrors,
                          insecureRegistries: Array.isArray(parsed['insecure-registries']) ? parsed['insecure-registries'].map(String) : settings.insecureRegistries,
                          ipv6: typeof parsed.ipv6 === 'boolean' ? parsed.ipv6 : settings.ipv6,
                          iptables: typeof parsed.iptables === 'boolean' ? parsed.iptables : settings.iptables,
                          liveRestore: typeof parsed['live-restore'] === 'boolean' ? parsed['live-restore'] : settings.liveRestore,
                          dataRoot: typeof parsed['data-root'] === 'string' ? parsed['data-root'] : settings.dataRoot,
                          storageDriver: typeof parsed['storage-driver'] === 'string' ? parsed['storage-driver'] : settings.storageDriver,
                          rawJson: rawJsonDraft,
                        };
                        void saveSettings(next);
                      } catch {
                        onFeedback('daemon.json 格式不正确，请检查 JSON 语法');
                      }
                    }}
                    className="h-8 px-3 rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 text-xs font-medium"
                  >
                    <Check className="w-3.5 h-3.5 text-emerald-500" /> 解析并应用 JSON
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Inline Settings Editor Modal */}
      {modal && (
        <div className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4">
          <div className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">{modal.title}</h3>
              <button type="button" onClick={() => setModal(null)} className="text-slate-400 hover:text-slate-700"><X className="w-4 h-4" /></button>
            </div>
            <p className="text-[11px] text-slate-500">{modal.hint}</p>
            {modal.field === 'unixSocket' ? (
              <input
                value={modal.value}
                onChange={(e) => setModal({ ...modal, value: e.target.value })}
                className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            ) : (
              <textarea
                rows={5}
                value={modal.value}
                onChange={(e) => setModal({ ...modal, value: e.target.value })}
                placeholder="每行一项"
                className="w-full p-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            )}
            <div className="flex items-center justify-end gap-2 pt-2">
              <button type="button" onClick={() => setModal(null)} className="h-8 px-3 rounded border border-slate-200 dark:border-slate-700">取消</button>
              <button
                type="button"
                onClick={() => {
                  const next = { ...settings };
                  if (modal.field === 'unixSocket') {
                    next.unixSocket = modal.value.trim() || 'unix:///var/run/docker.sock';
                  } else {
                    next[modal.field] = modal.value
                      .split('\n')
                      .map((l) => l.trim())
                      .filter(Boolean);
                  }
                  onChange(next);
                  setModal(null);
                  void saveSettings(next);
                }}
                className="h-8 px-3 rounded bg-blue-600 hover:bg-blue-700 text-white font-medium"
              >
                确认并保存
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
