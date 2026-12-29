import React, { useCallback, useEffect, useState } from 'react';
import {
  Users,
  Plus,
  RefreshCw,
  Edit3,
  Trash2,
  KeyRound,
  ShieldCheck,
  X,
  Check,
  Copy,
  Link2,
  Unlink,
  Mail,
  CheckCircle2,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import { buildDefaultPermissions, PERMISSION_MODULES, roleLabel } from '../lib/permissions';
import type { AuthStatus, BoundOAuthAccountItem, ManagedUserItem, UserPermissionsMap, UserRole, WebsiteGroup } from '../types';
import { FloatingNotice } from './FloatingNotice';

interface UsersViewProps {
  authStatus: AuthStatus | null;
}

interface UserFormState {
  id: string;
  username: string;
  email: string;
  originalEmail: string;
  displayName: string;
  role: UserRole;
  enabled: boolean;
  password: string;
  permissions: UserPermissionsMap;
  allowedWebsiteGroups: string[];
}

function emptyForm(role: UserRole = 'operator'): UserFormState {
  return {
    id: '',
    username: '',
    email: '',
    originalEmail: '',
    displayName: '',
    role,
    enabled: true,
    password: '',
    permissions: buildDefaultPermissions(role),
    allowedWebsiteGroups: [],
  };
}

export const UsersView: React.FC<UsersViewProps> = ({ authStatus }) => {
  const [users, setUsers] = useState<ManagedUserItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'info' | 'success' | 'error'; text: string } | null>(null);

  const [editing, setEditing] = useState<UserFormState | null>(null);
  const [resetResult, setResetResult] = useState<{ username: string; token: string; expiresAt: string } | null>(null);
  const [copiedKey, setCopiedKey] = useState('');

  // OAuth bindings (moved from SecurityView into UsersView)
  const [oauthBindings, setOauthBindings] = useState<BoundOAuthAccountItem[]>([]);
  const [websiteGroups, setWebsiteGroups] = useState<WebsiteGroup[]>([]);
  const [bindTargetUser, setBindTargetUser] = useState<ManagedUserItem | null>(null);
  const [bindForm, setBindForm] = useState({ subject: '', email: '', displayName: '' });

  // Email change verification code state
  const [emailVerifyCode, setEmailVerifyCode] = useState('');
  const [sendingEmailCode, setSendingEmailCode] = useState(false);
  const [confirmingEmailCode, setConfirmingEmailCode] = useState(false);

  const isAdmin = !authStatus?.role || authStatus.role === 'admin';

  const loadUsers = useCallback(async () => {
    setLoading(true);
    try {
      const [usersRes, oauthRes, groupsRes] = await Promise.all([
        apiRequest<{ users?: ManagedUserItem[] }>('/api/users'),
        apiRequest<{ bindings?: BoundOAuthAccountItem[]; boundAccounts?: BoundOAuthAccountItem[] }>('/api/security/oauth').catch(() => ({ bindings: [] as BoundOAuthAccountItem[], boundAccounts: [] as BoundOAuthAccountItem[] })),
        apiRequest<{ groups?: WebsiteGroup[] }>('/api/panel/website-groups').catch(() => ({ groups: [] as WebsiteGroup[] })),
      ]);
      setUsers(usersRes.users || []);
      setOauthBindings((oauthRes.bindings || oauthRes.boundAccounts || []).filter((b: BoundOAuthAccountItem) => b.provider === 'wimotek'));
      setWebsiteGroups(groupsRes.groups || []);
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : '加载用户列表失败' });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  const copyText = async (key: string, val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(''), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleSaveUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    if (!editing.username.trim()) {
      setFeedback({ type: 'error', text: '用户名不能为空' });
      return;
    }
    if (!editing.id && editing.password.length < 8) {
      setFeedback({ type: 'error', text: '新建用户初始密码至少 8 位' });
      return;
    }
    if (editing.id && editing.password && editing.password.length < 8) {
      setFeedback({ type: 'error', text: '新密码至少 8 位（留空表示不修改密码）' });
      return;
    }
    setBusy(true);
    try {
      if (editing.id) {
        const emailChanged = editing.email.trim().toLowerCase() !== editing.originalEmail.trim().toLowerCase();
        await apiRequest(`/api/users/${encodeURIComponent(editing.id)}`, {
          method: 'PUT',
          body: JSON.stringify({
            username: editing.username.trim(),
            email: editing.email.trim(),
            emailCode: emailChanged ? emailVerifyCode.trim() : undefined,
            displayName: editing.displayName.trim(),
            role: editing.role,
            enabled: editing.enabled,
            password: editing.password || undefined,
            permissions: editing.permissions,
            allowedWebsiteGroups: editing.role === 'admin' ? [] : editing.allowedWebsiteGroups,
          }),
        });
        setEmailVerifyCode('');
        setFeedback({ type: 'success', text: `已更新用户 ${editing.username} 的资料与权限` });
      } else {
        await apiRequest('/api/users', {
          method: 'POST',
          body: JSON.stringify({
            username: editing.username.trim(),
            email: editing.email.trim(),
            displayName: editing.displayName.trim(),
            role: editing.role,
            enabled: editing.enabled,
            password: editing.password,
            permissions: editing.permissions,
            allowedWebsiteGroups: editing.role === 'admin' ? [] : editing.allowedWebsiteGroups,
          }),
        });
        setFeedback({ type: 'success', text: `已创建用户 ${editing.username}` });
      }
      setEditing(null);
      await loadUsers();
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : '保存用户失败' });
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteUser = async (user: ManagedUserItem) => {
    setBusy(true);
    try {
      await apiRequest(`/api/users/${encodeURIComponent(user.id)}`, { method: 'DELETE' });
      setFeedback({ type: 'success', text: `已删除用户 ${user.username}` });
      await loadUsers();
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : '删除用户失败' });
    } finally {
      setBusy(false);
    }
  };

  const handleToggleUser = async (user: ManagedUserItem) => {
    setBusy(true);
    try {
      await apiRequest(`/api/users/${encodeURIComponent(user.id)}`, {
        method: 'PUT',
        body: JSON.stringify({ enabled: !user.enabled }),
      });
      setFeedback({ type: 'success', text: `已${!user.enabled ? '启用' : '停用'}用户 ${user.username}` });
      await loadUsers();
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : '切换状态失败' });
    } finally {
      setBusy(false);
    }
  };

  const handleIssueResetToken = async (user: ManagedUserItem) => {
    setBusy(true);
    try {
      const res = await apiRequest<{ token?: string; expiresAt?: string; message?: string }>(
        `/api/users/${encodeURIComponent(user.id)}/reset-token`,
        { method: 'POST', body: '{}' }
      );
      if (res.token) {
        setResetResult({
          username: user.username,
          token: res.token,
          expiresAt: res.expiresAt || '',
        });
      }
      setFeedback({ type: 'success', text: res.message || `已为用户 ${user.username} 生成一次性密码重置口令` });
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : '生成重置口令失败' });
    } finally {
      setBusy(false);
    }
  };

  const handleBindOAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!bindTargetUser) return;
    setBusy(true);
    try {
      await apiRequest('/api/security/oauth/bindings', {
        method: 'POST',
        body: JSON.stringify({
          userId: bindTargetUser.id,
          provider: 'wimotek',
          subject: bindForm.subject.trim() || bindForm.email.trim(),
          email: bindForm.email.trim(),
          displayName: bindForm.displayName.trim() || bindTargetUser.displayName || bindTargetUser.username,
        }),
      });
      setFeedback({ type: 'success', text: `已为用户 ${bindTargetUser.username} 绑定 Wimotek OAuth 身份` });
      setBindTargetUser(null);
      setBindForm({ subject: '', email: '', displayName: '' });
      await loadUsers();
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : '绑定 OAuth 账号失败' });
    } finally {
      setBusy(false);
    }
  };

  const handleUnbindOAuth = async (binding: BoundOAuthAccountItem) => {
    setBusy(true);
    try {
      await apiRequest(`/api/security/oauth/bindings/${encodeURIComponent(binding.id)}`, {
        method: 'DELETE',
      });
      setFeedback({ type: 'success', text: `已解绑 Wimotek OAuth (${binding.email || binding.subject})` });
      await loadUsers();
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : '解绑失败' });
    } finally {
      setBusy(false);
    }
  };

  const handleSendEmailChangeCode = async () => {
    if (!editing?.id || !editing.email.trim()) {
      setFeedback({ type: 'error', text: '请先输入新邮箱地址' });
      return;
    }
    setSendingEmailCode(true);
    try {
      const res = await apiRequest<{ message?: string }>(
        `/api/users/${encodeURIComponent(editing.id)}/email-change/send-code`,
        { method: 'POST', body: JSON.stringify({ email: editing.email.trim() }) }
      );
      setFeedback({ type: 'success', text: res.message || '验证码已发送至新邮箱' });
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : '发送验证码失败' });
    } finally {
      setSendingEmailCode(false);
    }
  };

  const handleConfirmEmailChange = async () => {
    if (!editing?.id || !editing.email.trim() || !emailVerifyCode.trim()) {
      setFeedback({ type: 'error', text: '请填写新邮箱和验证码' });
      return;
    }
    setConfirmingEmailCode(true);
    try {
      const res = await apiRequest<{ message?: string }>(
        `/api/users/${encodeURIComponent(editing.id)}/email-change/confirm`,
        {
          method: 'POST',
          body: JSON.stringify({ email: editing.email.trim(), code: emailVerifyCode.trim() }),
        }
      );
      setEditing({ ...editing, originalEmail: editing.email.trim().toLowerCase() });
      setEmailVerifyCode('');
      setFeedback({ type: 'success', text: res.message || '邮箱已验证并更新' });
      await loadUsers();
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : '验证邮箱失败' });
    } finally {
      setConfirmingEmailCode(false);
    }
  };

  const groupedModules = PERMISSION_MODULES.reduce<Record<string, typeof PERMISSION_MODULES>>((acc, m) => {
    if (!acc[m.group]) acc[m.group] = [];
    acc[m.group].push(m);
    return acc;
  }, {});

  const summarizePerms = (u: ManagedUserItem) => {
    if (u.role === 'admin') return '全部模块（完全读写）';
    const perms = u.permissions || buildDefaultPermissions(u.role);
    const writeCount = PERMISSION_MODULES.filter((m) => perms[m.id] === 'write').length;
    const readCount = PERMISSION_MODULES.filter((m) => perms[m.id] === 'read').length;
    return `可写 ${writeCount} · 只读 ${readCount} / ${PERMISSION_MODULES.length}`;
  };

  const summarizeSiteGroups = (u: ManagedUserItem) => {
    if (u.role === 'admin') return '';
    const allowed = u.allowedWebsiteGroups || [];
    if (allowed.length === 0) return '站点分组：全部';
    const names = allowed.map((gid) => websiteGroups.find((g) => g.id === gid)?.name || gid);
    return `站点分组：${names.join('、')}`;
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight flex items-center gap-2">
            <Users className="w-5 h-5 text-blue-600 dark:text-blue-400" />
            多用户与权限分配
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            管理控制台登录账号、RBAC 角色与模块级读写权限；MCP / API Token 会自动与所属用户权限取交集实现严格隔离
          </p>
        </div>
        <div className="flex items-center gap-2">
          {isAdmin && (
            <button
              type="button"
              onClick={() => setEditing(emptyForm('operator'))}
              className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
            >
              <Plus className="w-3.5 h-3.5" /> 新增用户
            </button>
          )}
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadUsers()}
            className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> 刷新
          </button>
        </div>
      </div>

      {/* Role Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
          <div className="text-xs text-slate-500">账号总数</div>
          <div className="text-xl font-semibold tabular-nums mt-0.5">{users.length}</div>
          <div className="text-[11px] text-slate-400 mt-0.5">
            启用 {users.filter((u) => u.enabled !== false).length} 个
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
          <div className="text-xs text-slate-500">超级管理员</div>
          <div className="text-xl font-semibold tabular-nums mt-0.5">
            {users.filter((u) => u.role === 'admin').length}
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">全局安全与权限管理</div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
          <div className="text-xs text-slate-500">运维工程师</div>
          <div className="text-xl font-semibold tabular-nums mt-0.5">
            {users.filter((u) => u.role === 'operator').length}
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">日常容器、网站与云资源运维</div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
          <div className="text-xs text-slate-500">只读 / 自定义</div>
          <div className="text-xl font-semibold tabular-nums mt-0.5">
            {users.filter((u) => u.role === 'viewer' || u.role === 'custom').length}
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">按模块最小权限隔离</div>
        </div>
      </div>

      <FloatingNotice
        message={feedback?.text}
        type={feedback?.type || 'info'}
        onClose={() => setFeedback(null)}
      />

      {resetResult && (
        <div className="rounded-lg border border-amber-200 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/30 p-4 space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-amber-900 dark:text-amber-200">
              已为用户 {resetResult.username} 生成一次性密码重置口令（仅展示一次）
            </span>
            <button type="button" onClick={() => setResetResult(null)} className="text-amber-700 dark:text-amber-300 hover:underline">关闭</button>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <code className="flex-1 min-w-[200px] px-3 py-1.5 rounded bg-white dark:bg-slate-950 border border-amber-300 dark:border-amber-800 font-mono break-all">
              {resetResult.token}
            </code>
            <button
              type="button"
              onClick={() => void copyText('reset', resetResult.token)}
              className="h-8 px-3 rounded border border-amber-300 dark:border-amber-700 bg-white dark:bg-slate-900 inline-flex items-center gap-1"
            >
              {copiedKey === 'reset' ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedKey === 'reset' ? '已复制' : '复制口令'}
            </button>
          </div>
          <div className="text-[11px] text-amber-800/80 dark:text-amber-300/80">
            请将该口令安全发送给用户，在登录页点击“忘记密码？”即可设置新密码。过期时间：{resetResult.expiresAt || '30 分钟后'}
          </div>
        </div>
      )}

      {/* Users Table */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
            <tr>
              <th className="py-2.5 px-4 font-medium">用户名 / 姓名</th>
              <th className="py-2.5 px-3 font-medium">邮箱</th>
              <th className="py-2.5 px-3 font-medium">OAuth 绑定</th>
              <th className="py-2.5 px-3 font-medium">角色</th>
              <th className="py-2.5 px-3 font-medium">模块权限</th>
              <th className="py-2.5 px-3 font-medium">状态</th>
              <th className="py-2.5 px-3 font-medium">最近登录</th>
              <th className="py-2.5 px-4 font-medium text-right">操作</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {users.map((u) => {
              const userBindings = oauthBindings.filter(
                (b) =>
                  (b.userId && b.userId === u.id) ||
                  (b.linkedUserId && b.linkedUserId === u.id) ||
                  (b.linkedUsername && b.linkedUsername === u.username)
              );
              return (
              <tr key={u.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                <td className="py-2.5 px-4">
                  <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                    {u.username}
                    {u.isPrimaryAdmin && (
                      <span className="px-1.5 py-0.5 rounded bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300 text-[10px] font-sans font-medium">
                        主管理员
                      </span>
                    )}
                  </div>
                  {u.displayName && <div className="text-[11px] text-slate-400">{u.displayName}</div>}
                </td>
                <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-300">
                  <div className="flex items-center gap-1.5">
                    <span>{u.email || '-'}</span>
                    {u.email && u.emailVerified && (
                      <span title="邮箱已验证" className="text-emerald-600 dark:text-emerald-400 shrink-0">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                      </span>
                    )}
                  </div>
                </td>
                <td className="py-2.5 px-3">
                  {userBindings.length > 0 ? (
                    <div className="space-y-1">
                      {userBindings.map((b) => (
                        <div key={b.id} className="flex items-center gap-1.5 text-[11px]">
                          <span className="font-mono text-blue-600 dark:text-blue-400 truncate max-w-[140px]" title={b.email || b.subject}>
                            {b.email || b.subject}
                          </span>
                          {isAdmin && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => void handleUnbindOAuth(b)}
                              className="text-red-500 hover:underline inline-flex items-center gap-0.5 shrink-0"
                            >
                              <Unlink className="w-3 h-3" /> 解绑
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  ) : isAdmin ? (
                    <button
                      type="button"
                      onClick={() => {
                        setBindTargetUser(u);
                        setBindForm({ subject: u.email || '', email: u.email || '', displayName: u.displayName || '' });
                      }}
                      className="text-[11px] text-slate-500 hover:text-blue-600 dark:hover:text-blue-400 inline-flex items-center gap-1"
                    >
                      <Link2 className="w-3 h-3" /> 绑定 Wimotek
                    </button>
                  ) : (
                    <span className="text-slate-400">未绑定</span>
                  )}
                </td>
                <td className="py-2.5 px-3 whitespace-nowrap">
                  <span
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-medium ${
                      u.role === 'admin'
                        ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                        : u.role === 'operator'
                        ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300'
                        : u.role === 'viewer'
                        ? 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300'
                        : 'bg-amber-50 dark:bg-amber-950/50 text-amber-700 dark:text-amber-300'
                    }`}
                  >
                    <ShieldCheck className="w-3 h-3" />
                    {roleLabel(u.role)}
                  </span>
                </td>
                <td className="py-2.5 px-3 text-slate-600 dark:text-slate-300">
                  <div>{summarizePerms(u)}</div>
                  {u.role !== 'admin' && (
                    <div className="text-[11px] text-slate-400 mt-0.5 truncate max-w-[220px]" title={summarizeSiteGroups(u)}>
                      {summarizeSiteGroups(u)}
                    </div>
                  )}
                </td>
                <td className="py-2.5 px-3 whitespace-nowrap">
                  <span className={u.enabled !== false ? 'text-emerald-600 dark:text-emerald-400 font-medium' : 'text-slate-400'}>
                    {u.enabled !== false ? '已启用' : '已停用'}
                  </span>
                </td>
                <td className="py-2.5 px-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                  {u.lastLoginAt ? new Date(u.lastLoginAt).toLocaleString() : '从未登录'}
                </td>
                <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-2">
                  {isAdmin && (
                    <>
                      <button
                        type="button"
                        onClick={() => {
                          setEmailVerifyCode('');
                          setEditing({
                            id: u.id,
                            username: u.username,
                            email: u.email || '',
                            originalEmail: u.email || '',
                            displayName: u.displayName || '',
                            role: u.role,
                            enabled: u.enabled !== false,
                            password: '',
                            permissions: { ...buildDefaultPermissions(u.role), ...(u.permissions || {}) },
                            allowedWebsiteGroups: u.allowedWebsiteGroups ? [...u.allowedWebsiteGroups] : [],
                          });
                        }}
                        className="text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                      >
                        <Edit3 className="w-3 h-3" /> 编辑
                      </button>
                      {!u.isPrimaryAdmin && (
                        <>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleIssueResetToken(u)}
                            className="text-amber-600 dark:text-amber-400 hover:underline inline-flex items-center gap-1"
                          >
                            <KeyRound className="w-3 h-3" /> 重置口令
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleToggleUser(u)}
                            className="text-slate-600 dark:text-slate-300 hover:underline"
                          >
                            {u.enabled !== false ? '停用' : '启用'}
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleDeleteUser(u)}
                            className="text-red-600 dark:text-red-400 hover:underline inline-flex items-center gap-1"
                          >
                            <Trash2 className="w-3 h-3" /> 删除
                          </button>
                        </>
                      )}
                    </>
                  )}
                </td>
              </tr>
              );
            })}
            {users.length === 0 && (
              <tr>
                <td colSpan={8} className="py-10 text-center text-slate-400">
                  {loading ? '正在加载用户列表...' : '暂无可管理的用户'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Create / Edit User & RBAC Matrix Modal */}
      {editing && (
        <div className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4">
          <form
            onSubmit={handleSaveUser}
            className="w-full max-w-3xl max-h-[90vh] overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">
                {editing.id ? `编辑用户与权限：${editing.username}` : '创建新用户并分配权限'}
              </h3>
              <button type="button" onClick={() => setEditing(null)} className="text-slate-400 hover:text-slate-700">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block text-slate-500 mb-1">用户名 *</label>
                <input
                  required
                  value={editing.username}
                  onChange={(e) => setEditing({ ...editing, username: e.target.value })}
                  placeholder="ops_alice"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">显示名称</label>
                <input
                  value={editing.displayName}
                  onChange={(e) => setEditing({ ...editing, displayName: e.target.value })}
                  placeholder="Alice (SRE)"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">绑定邮箱（修改时需验证码校验）</label>
                <input
                  type="email"
                  value={editing.email}
                  onChange={(e) => setEditing({ ...editing, email: e.target.value })}
                  placeholder="alice@example.com"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
                {editing.id && editing.email.trim() && editing.email.trim().toLowerCase() !== editing.originalEmail.trim().toLowerCase() && (
                  <div className="mt-2 flex flex-wrap items-center gap-1.5">
                    <input
                      type="text"
                      value={emailVerifyCode}
                      onChange={(e) => setEmailVerifyCode(e.target.value)}
                      placeholder="6 位邮箱验证码"
                      maxLength={6}
                      className="w-32 h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-[11px]"
                    />
                    <button
                      type="button"
                      disabled={sendingEmailCode}
                      onClick={() => void handleSendEmailChangeCode()}
                      className="h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-[11px] inline-flex items-center gap-1"
                    >
                      <Mail className="w-3 h-3" />
                      {sendingEmailCode ? '发送中...' : '发送验证码'}
                    </button>
                    <button
                      type="button"
                      disabled={confirmingEmailCode || !emailVerifyCode.trim()}
                      onClick={() => void handleConfirmEmailChange()}
                      className="h-8 px-2.5 rounded-md bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white text-[11px]"
                    >
                      {confirmingEmailCode ? '验证中...' : '验证并更换'}
                    </button>
                  </div>
                )}
              </div>
              <div>
                <label className="block text-slate-500 mb-1">
                  {editing.id ? '新密码（留空不修改）' : '初始密码 *（至少 8 位）'}
                </label>
                <input
                  type="password"
                  value={editing.password}
                  onChange={(e) => setEditing({ ...editing, password: e.target.value })}
                  placeholder={editing.id ? '留空保持原密码' : '输入强密码'}
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">角色模板</label>
                <select
                  value={editing.role}
                  onChange={(e) => {
                    const nextRole = e.target.value as UserRole;
                    setEditing({
                      ...editing,
                      role: nextRole,
                      permissions: buildDefaultPermissions(nextRole),
                    });
                  }}
                  className="w-full h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="admin">超级管理员 (admin)</option>
                  <option value="operator">运维工程师 (operator)</option>
                  <option value="viewer">只读访客 (viewer)</option>
                  <option value="custom">自定义细粒度权限 (custom)</option>
                </select>
              </div>
              <div className="flex items-end pb-1.5">
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={editing.enabled}
                    onChange={(e) => setEditing({ ...editing, enabled: e.target.checked })}
                    className="w-4 h-4 rounded accent-blue-600"
                  />
                  <span>允许该用户登录控制台与调用个人 MCP Token</span>
                </label>
              </div>
            </div>

            {/* Granular Permission Matrix */}
            <div className="space-y-3 pt-2 border-t border-slate-200 dark:border-slate-800">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold">模块级权限矩阵</span>
                <span className="text-[11px] text-slate-400">
                  {editing.role === 'admin' ? '超级管理员默认拥有全部模块完全控制权' : '点击可逐模块设置 无权限 / 只读 / 可写'}
                </span>
              </div>

              {Object.entries(groupedModules).map(([group, mods]) => (
                <div key={group} className="rounded-md border border-slate-200 dark:border-slate-800 overflow-hidden">
                  <div className="px-3 py-1.5 bg-slate-50 dark:bg-slate-950/60 text-[11px] font-medium text-slate-500 border-b border-slate-200 dark:border-slate-800">
                    {group}
                  </div>
                  <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
                    {mods.map((mod) => {
                      const val = editing.role === 'admin' ? 'write' : editing.permissions[mod.id] || 'none';
                      return (
                        <div key={mod.id} className="px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="min-w-0">
                            <div className="font-medium">{mod.label}</div>
                            <div className="text-[11px] text-slate-400">{mod.description}</div>
                          </div>
                          <div className="inline-flex rounded-md border border-slate-200 dark:border-slate-700 p-0.5 shrink-0">
                            {(['none', 'read', 'write'] as const).map((lvl) => (
                              <button
                                key={lvl}
                                type="button"
                                disabled={editing.role === 'admin'}
                                onClick={() =>
                                  setEditing({
                                    ...editing,
                                    role: editing.role === 'admin' ? 'admin' : 'custom',
                                    permissions: { ...editing.permissions, [mod.id]: lvl },
                                  })
                                }
                                className={`px-2.5 py-0.5 rounded text-[11px] font-medium transition-colors ${
                                  val === lvl
                                    ? lvl === 'write'
                                      ? 'bg-blue-600 text-white'
                                      : lvl === 'read'
                                      ? 'bg-emerald-600 text-white'
                                      : 'bg-slate-600 text-white'
                                    : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-100'
                                }`}
                              >
                                {lvl === 'none' ? '禁止' : lvl === 'read' ? '只读' : '可写'}
                              </button>
                            ))}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>

            {/* Fine-grained Website Group RBAC Isolation */}
            <div className="space-y-2.5 pt-2 border-t border-slate-200 dark:border-slate-800">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="text-xs font-semibold">站点分组级访问隔离</span>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    {editing.role === 'admin'
                      ? '超级管理员默认可访问所有网站分组'
                      : '不勾选任何分组表示允许访问全部站点分组；勾选后仅能查看、编辑及同步所属分组下的站点'}
                  </p>
                </div>
                {editing.role !== 'admin' && editing.allowedWebsiteGroups.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setEditing({ ...editing, allowedWebsiteGroups: [] })}
                    className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline"
                  >
                    恢复不限制（全部分组）
                  </button>
                )}
              </div>

              {websiteGroups.length === 0 ? (
                <div className="text-[11px] text-slate-400">暂无自定义网站分组，将默认采用全部分组权限。</div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                  {websiteGroups.map((g) => {
                    const checked = editing.allowedWebsiteGroups.includes(g.id);
                    return (
                      <label
                        key={g.id}
                        className={`flex items-center gap-2 px-3 py-2 rounded-md border text-xs cursor-pointer transition-colors ${
                          editing.role === 'admin'
                            ? 'opacity-50 border-slate-200 dark:border-slate-800 cursor-not-allowed'
                            : checked
                              ? 'border-blue-500 bg-blue-50/40 dark:bg-blue-950/20 text-slate-900 dark:text-white'
                              : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/40 text-slate-700 dark:text-slate-300'
                        }`}
                      >
                        <input
                          type="checkbox"
                          disabled={editing.role === 'admin'}
                          checked={editing.role === 'admin' ? true : checked}
                          onChange={(e) => {
                            if (editing.role === 'admin') return;
                            const next = e.target.checked
                              ? Array.from(new Set([...editing.allowedWebsiteGroups, g.id]))
                              : editing.allowedWebsiteGroups.filter((id) => id !== g.id);
                            setEditing({ ...editing, allowedWebsiteGroups: next });
                          }}
                          className="accent-blue-600"
                        />
                        <span className="truncate font-medium">{g.name}</span>
                      </label>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setEditing(null)}
                className="h-9 px-4 rounded-md border border-slate-200 dark:border-slate-700 text-xs font-medium"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={busy}
                className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-xs font-medium"
              >
                {busy ? '保存中...' : '保存用户与权限'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Bind Wimotek OAuth Identity Modal */}
      {bindTargetUser && (
        <div className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4">
          <form
            onSubmit={handleBindOAuth}
            className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4 text-xs"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold flex items-center gap-2">
                <Link2 className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                绑定 Wimotek OAuth：{bindTargetUser.username}
              </h3>
              <button type="button" onClick={() => setBindTargetUser(null)} className="text-slate-400 hover:text-slate-700">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div>
              <label className="block text-slate-500 mb-1">Wimotek 邮箱 (Email)</label>
              <input
                type="email"
                value={bindForm.email}
                onChange={(e) => setBindForm({ ...bindForm, email: e.target.value })}
                placeholder="user@wimotek.com"
                className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-500 mb-1">OIDC Subject ID（留空则使用邮箱作为标识）</label>
              <input
                type="text"
                value={bindForm.subject}
                onChange={(e) => setBindForm({ ...bindForm, subject: e.target.value })}
                placeholder="sub-123456"
                className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-500 mb-1">备注显示名（可选）</label>
              <input
                type="text"
                value={bindForm.displayName}
                onChange={(e) => setBindForm({ ...bindForm, displayName: e.target.value })}
                placeholder={bindTargetUser.displayName || bindTargetUser.username}
                className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2 border-t border-slate-100 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setBindTargetUser(null)}
                className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={busy}
                className="h-8 px-4 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white font-medium"
              >
                {busy ? '绑定中...' : '确认绑定'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
