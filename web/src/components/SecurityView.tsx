import React, { useEffect, useState, useCallback } from 'react';
import {
  Shield,
  Lock,
  Copy,
  Check,
  Shuffle,
  Save,
  KeyRound,
  RefreshCw,
  Terminal,
  Trash2,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type { AuditLogEntry, SecurityConfig, TLSStatus } from '../types';

export const SecurityView: React.FC = () => {
  const [config, setConfig] = useState<SecurityConfig | null>(null);
  const [tls, setTls] = useState<TLSStatus | null>(null);
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [entranceEnabled, setEntranceEnabled] = useState(false);
  const [entranceInput, setEntranceInput] = useState('');
  const [copiedUrl, setCopiedUrl] = useState(false);
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState('');

  const [pwdForm, setPwdForm] = useState({ currentPassword: '', newPassword: '', confirmPassword: '' });

  const loadAll = useCallback(async () => {
    const [secRes, logRes] = await Promise.all([
      apiRequest<{ security: SecurityConfig; tlsStatus?: TLSStatus }>('/api/security/config'),
      apiRequest<{ logs: AuditLogEntry[] }>('/api/audit/logs?limit=50').catch(() => ({ logs: [] })),
    ]);
    setConfig(secRes.security);
    setTls(secRes.tlsStatus || null);
    setLogs(logRes.logs || []);
    const ent = (secRes.security.securityEntrance || '').trim();
    setEntranceEnabled(ent.length > 0);
    setEntranceInput(ent);
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const generateRandomEntrance = () => {
    const chars = 'abcdefghjkmnpqrstuvwxyz23456789';
    const arr = new Uint8Array(10);
    crypto.getRandomValues(arr);
    const next = Array.from(arr, (b) => chars[b % chars.length]).join('');
    setEntranceEnabled(true);
    setEntranceInput(next);
  };

  const fullEntranceUrl = entranceEnabled && entranceInput.trim()
    ? `${window.location.origin}/${entranceInput.trim().replace(/^\/+|\/+$/g, '')}`
    : window.location.origin;

  const copyEntranceUrl = async () => {
    try {
      await navigator.clipboard.writeText(fullEntranceUrl);
      setCopiedUrl(true);
      setTimeout(() => setCopiedUrl(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const saveSecurityConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!config) return;
    const cleanEntrance = entranceEnabled ? entranceInput.trim().replace(/^\/+|\/+$/g, '') : '';
    if (entranceEnabled && !/^[A-Za-z0-9_-]{4,64}$/.test(cleanEntrance)) {
      setFeedback('安全入口路径仅支持 4-64 位字母、数字、下划线或连字符');
      return;
    }
    setSaving(true);
    setFeedback('');
    try {
      const res = await apiRequest<{ security: SecurityConfig }>('/api/security/config', {
        method: 'PUT',
        body: JSON.stringify({
          ...config,
          securityEntrance: cleanEntrance,
        }),
      });
      setConfig(res.security);
      setEntranceEnabled(!!res.security.securityEntrance);
      setEntranceInput(res.security.securityEntrance || '');
      setFeedback(
        res.security.securityEntrance
          ? `安全入口已启用：${window.location.origin}/${res.security.securityEntrance}（当前浏览器已自动放行）`
          : '安全策略已保存（安全入口已关闭）'
      );
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '保存安全配置失败');
    } finally {
      setSaving(false);
    }
  };

  const changePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pwdForm.newPassword.length < 8) {
      setFeedback('新密码长度至少需要 8 位');
      return;
    }
    if (pwdForm.newPassword !== pwdForm.confirmPassword) {
      setFeedback('两次输入的新密码不一致');
      return;
    }
    try {
      await apiRequest('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({
          currentPassword: pwdForm.currentPassword,
          newPassword: pwdForm.newPassword,
        }),
      });
      setPwdForm({ currentPassword: '', newPassword: '', confirmPassword: '' });
      setFeedback('管理员密码已更新');
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '修改密码失败');
    }
  };

  const generateSelfSigned = async () => {
    setFeedback('正在生成 ECDSA P-256 自签名 TLS 证书...');
    try {
      const res = await apiRequest<{ message?: string; status?: TLSStatus }>('/api/tls/self-signed', {
        method: 'POST',
        body: JSON.stringify({ commonName: window.location.hostname || 'localhost', days: 365 }),
      });
      if (res.status) setTls(res.status);
      setFeedback(res.message || '自签名证书已生成并热加载');
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '生成证书失败');
    }
  };

  const reloadTls = async () => {
    try {
      const res = await apiRequest<{ message?: string; status?: TLSStatus }>('/api/tls/reload', {
        method: 'POST',
        body: '{}',
      });
      if (res.status) setTls(res.status);
      setFeedback(res.message || 'TLS 证书已热重载');
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '热重载失败');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold tracking-tight">安全与审计配置</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
          配置面板安全入口、防爆破策略、HTTPS TLS 证书、管理员凭据与审计日志
        </p>
      </div>

      {feedback && (
        <div className="rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 px-4 py-2.5 text-xs text-blue-800 dark:text-blue-200 flex items-center justify-between gap-2">
          <span>{feedback}</span>
          <button type="button" onClick={() => setFeedback('')} className="hover:underline shrink-0">关闭</button>
        </div>
      )}

      {/* Security Entrance & Anti-Bot Form */}
      {config && (
        <form onSubmit={saveSecurityConfig} className="space-y-5">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold flex items-center gap-2">
                  <Lock className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                  安全入口 (Security Entrance)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  Enabling security entrance will only allow logging in to the panel through specified security entrance.
                  启用后，直接访问根路径将返回隐匿 404，仅允许通过专属入口路径解锁登录页。
                </p>
              </div>
              <label className="inline-flex items-center gap-2 cursor-pointer text-xs font-medium">
                <input
                  type="checkbox"
                  checked={entranceEnabled}
                  onChange={(e) => {
                    const checked = e.target.checked;
                    setEntranceEnabled(checked);
                    if (checked && !entranceInput.trim()) {
                      generateRandomEntrance();
                    }
                  }}
                  className="w-4 h-4 rounded accent-blue-600"
                />
                <span>{entranceEnabled ? '已启用安全入口' : '未启用'}</span>
              </label>
            </div>

            {entranceEnabled && (
              <div className="space-y-3 pt-2 border-t border-slate-100 dark:border-slate-800">
                <div className="flex flex-col sm:flex-row gap-2">
                  <div className="flex-1 flex items-center rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 overflow-hidden">
                    <span className="px-3 text-xs font-mono text-slate-400 border-r border-slate-200 dark:border-slate-800 select-none">
                      /
                    </span>
                    <input
                      type="text"
                      value={entranceInput}
                      onChange={(e) => setEntranceInput(e.target.value)}
                      placeholder="例如: np-8a9k2m7x"
                      className="flex-1 h-9 px-3 bg-transparent text-xs font-mono focus:outline-none"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={generateRandomEntrance}
                    className="h-9 px-3 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center justify-center gap-1.5"
                  >
                    <Shuffle className="w-3.5 h-3.5" /> 随机生成
                  </button>
                </div>

                <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="min-w-0">
                    <span className="text-slate-500 dark:text-slate-400 mr-2">面板登录入口地址:</span>
                    <code className="font-mono text-blue-600 dark:text-blue-400 break-all">{fullEntranceUrl}</code>
                  </div>
                  <button
                    type="button"
                    onClick={() => void copyEntranceUrl()}
                    className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs inline-flex items-center gap-1 shrink-0"
                  >
                    {copiedUrl ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedUrl ? '已复制' : '复制地址'}
                  </button>
                </div>

                <div className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center gap-1.5 font-mono">
                  <Terminal className="w-3.5 h-3.5 shrink-0" />
                  <span>遗忘安全入口时可在宿主机执行: netpctl user-info 或 netpctl reset entrance</span>
                </div>
              </div>
            )}
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <Shield className="w-4 h-4 text-slate-500" />
              登录防爆破与验证码策略
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">验证码复杂度</label>
                <select
                  value={config.captchaDifficulty}
                  onChange={(e) => setConfig({ ...config, captchaDifficulty: e.target.value as 'standard' | 'high' })}
                  className="w-full h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="standard">标准 (5 位)</option>
                  <option value="high">高强度 (6 位)</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">PoW 计算难度 (1-4)</label>
                <input
                  type="number"
                  min={1}
                  max={4}
                  value={config.powDifficulty}
                  onChange={(e) => setConfig({ ...config, powDifficulty: Number(e.target.value) || 2 })}
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">最大失败锁定次数</label>
                <input
                  type="number"
                  min={3}
                  max={20}
                  value={config.maxLoginAttempts}
                  onChange={(e) => setConfig({ ...config, maxLoginAttempts: Number(e.target.value) || 5 })}
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">IP 锁定时长 (分钟)</label>
                <input
                  type="number"
                  min={1}
                  max={1440}
                  value={config.lockoutMinutes}
                  onChange={(e) => setConfig({ ...config, lockoutMinutes: Number(e.target.value) || 15 })}
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                />
              </div>
            </div>

            <div className="flex items-center justify-between pt-2">
              <label className="inline-flex items-center gap-2 text-xs">
                <input
                  type="checkbox"
                  checked={config.requireSliderVerify}
                  onChange={(e) => setConfig({ ...config, requireSliderVerify: e.target.checked })}
                  className="w-4 h-4 rounded accent-blue-600"
                />
                <span>连续登录失败后启用滑块二次校验</span>
              </label>

              <button
                type="submit"
                disabled={saving}
                className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-xs font-medium inline-flex items-center gap-1.5"
              >
                <Save className="w-3.5 h-3.5" />
                {saving ? '保存中...' : '保存安全配置'}
              </button>
            </div>
          </div>
        </form>
      )}

      {/* TLS + Change Password */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
          <h3 className="text-sm font-semibold">HTTPS / TLS 证书热管理</h3>
          <div className="text-xs text-slate-500 dark:text-slate-400 font-mono space-y-1">
            <div>HTTPS 端口: {tls?.httpsListening ? `:${tls.httpsPort} (已监听)` : '未开启'}</div>
            <div>证书目录: {tls?.certDir || '/certs'}</div>
            <div>当前状态: {tls?.hasCert ? `有效（剩余 ${tls.daysRemaining ?? '-'} 天）` : '未加载证书'}</div>
          </div>
          <div className="flex flex-wrap gap-2 pt-2">
            <button
              type="button"
              onClick={() => void reloadTls()}
              className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
            >
              <RefreshCw className="w-3.5 h-3.5" /> 热重载证书
            </button>
            <button
              type="button"
              onClick={() => void generateSelfSigned()}
              className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium"
            >
              生成自签名证书
            </button>
          </div>
        </div>

        <form onSubmit={changePassword} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
          <h3 className="text-sm font-semibold flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-slate-500" />
            修改管理员密码
          </h3>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <input
              type="password"
              placeholder="当前密码"
              value={pwdForm.currentPassword}
              onChange={(e) => setPwdForm({ ...pwdForm, currentPassword: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            />
            <input
              type="password"
              placeholder="新密码 (至少 8 位)"
              value={pwdForm.newPassword}
              onChange={(e) => setPwdForm({ ...pwdForm, newPassword: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            />
            <input
              type="password"
              placeholder="确认新密码"
              value={pwdForm.confirmPassword}
              onChange={(e) => setPwdForm({ ...pwdForm, confirmPassword: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            />
          </div>
          <div className="flex justify-end">
            <button type="submit" className="h-8 px-3.5 rounded-md bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 text-xs font-medium">
              更新密码
            </button>
          </div>
        </form>
      </div>

      {/* Audit Log Table */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h3 className="text-sm font-semibold">安全审计日志 ({logs.length})</h3>
          <button
            type="button"
            onClick={async () => {
              await apiRequest('/api/audit/purge', { method: 'POST', body: '{}' });
              setFeedback('审计日志已清空');
              await loadAll();
            }}
            className="text-xs text-red-600 dark:text-red-400 hover:underline inline-flex items-center gap-1"
          >
            <Trash2 className="w-3.5 h-3.5" /> 清空日志
          </button>
        </div>
        <div className="overflow-x-auto max-h-72">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800 sticky top-0">
              <tr>
                <th className="py-2 px-4 font-medium">时间</th>
                <th className="py-2 px-4 font-medium">事件</th>
                <th className="py-2 px-4 font-medium">主体 / IP</th>
                <th className="py-2 px-4 font-medium">描述</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {logs.map((l) => (
                <tr key={l.id}>
                  <td className="py-2 px-4 font-mono tabular-nums text-slate-500 whitespace-nowrap">{new Date(l.timestamp).toLocaleString()}</td>
                  <td className="py-2 px-4 font-mono whitespace-nowrap">{l.action}</td>
                  <td className="py-2 px-4 font-mono whitespace-nowrap">{l.actor} · {l.ip}</td>
                  <td className="py-2 px-4 text-slate-600 dark:text-slate-300">{l.details}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
