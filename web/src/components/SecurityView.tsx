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
  Key,
  Database,
  Link2,
  Unlink,
  PlugZap,
  Eraser,
  CheckCircle2,
  AlertCircle,
  ShieldCheck,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type {
  BoundOAuthAccountItem,
  OAuthProviderConfigItem,
  RedisConfigItem,
  SecurityConfig,
  TLSStatus,
} from '../types';

type SecurityTab = 'policy' | 'oauth' | 'redis';

interface RedisLiveStatus {
  connected: boolean;
  mode?: string;
  latencyMs?: number;
  version?: string;
  error?: string;
}

const OAUTH_PROVIDER_META: Array<{
  id: string;
  label: string;
  badge: string;
  desc: string;
}> = [
  { id: 'wimotek', label: 'Wimotek OAuth / OIDC', badge: 'OIDC', desc: '企业统一身份认证中心（支持 OIDC 自动发现、PKCE、直接登录与绑定限制）' },
];

export const SecurityView: React.FC = () => {
  const [tab, setTab] = useState<SecurityTab>('policy');
  const [feedback, setFeedback] = useState<{ type: 'info' | 'success' | 'error'; text: string } | null>(null);

  // ---- Security Policy / Entrance / TLS / Credentials ----
  const [config, setConfig] = useState<SecurityConfig | null>(null);
  const [tls, setTls] = useState<TLSStatus | null>(null);
  const [entranceEnabled, setEntranceEnabled] = useState(false);
  const [entranceInput, setEntranceInput] = useState('');
  const [copiedKey, setCopiedKey] = useState('');
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [pwdForm, setPwdForm] = useState({
    currentPassword: '',
    newUsername: '',
    newPassword: '',
    confirmPassword: '',
  });

  // ---- OAuth / OIDC ----
  const [oauthProviders, setOauthProviders] = useState<OAuthProviderConfigItem[]>([]);
  const [oauthBindings, setOauthBindings] = useState<BoundOAuthAccountItem[]>([]);
  const [selectedProvider, setSelectedProvider] = useState<string>('wimotek');
  const [oauthForm, setOauthForm] = useState({
    enabled: false,
    clientId: '',
    clientSecret: '',
    privateKey: '',
    issuerUrl: '',
    redirectUri: '',
    directLogin: false,
    allowNewUserRegistration: false,
    adminEmail: '',
    restrictToBoundOnly: true,
    tenantId: 'common',
    teamId: '',
    keyId: '',
  });
  const [savingOAuth, setSavingOAuth] = useState(false);
  const [linkingOAuth, setLinkingOAuth] = useState(false);

  // ---- Optional Redis Backend ----
  const [redisConfig, setRedisConfig] = useState<RedisConfigItem>({
    enabled: false,
    host: '127.0.0.1',
    port: 6379,
    db: 0,
    username: '',
    tls: false,
    keyPrefix: 'netpulse:',
    useForSessions: true,
    useForCache: true,
    useForRateLimit: true,
  });
  const [redisPassword, setRedisPassword] = useState('');
  const [clearRedisPassword, setClearRedisPassword] = useState(false);
  const [redisStatus, setRedisStatus] = useState<RedisLiveStatus | null>(null);
  const [savingRedis, setSavingRedis] = useState(false);
  const [testingRedis, setTestingRedis] = useState(false);

  // ---- Turnstile Secret Input ----
  const [turnstileSecretInput, setTurnstileSecretInput] = useState('');
  const [clearTurnstileSecret, setClearTurnstileSecret] = useState(false);

  const notify = (text: string, type: 'info' | 'success' | 'error' = 'info') => {
    setFeedback({ type, text });
  };

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(''), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const hydrateOAuthForm = useCallback((providers: OAuthProviderConfigItem[], providerId: string) => {
    const found = providers.find((p) => p.provider === providerId);
    setOauthForm({
      enabled: Boolean(found?.enabled),
      clientId: found?.clientId || '',
      clientSecret: '',
      privateKey: '',
      issuerUrl: found?.issuerUrl || (providerId === 'wimotek' ? 'https://auth.wimotek.com' : ''),
      redirectUri: found?.redirectUri || '',
      directLogin: Boolean(found?.directLogin),
      allowNewUserRegistration: Boolean(found?.allowNewUserRegistration),
      adminEmail: found?.adminEmail || '',
      restrictToBoundOnly: found?.restrictToBoundOnly !== undefined ? Boolean(found.restrictToBoundOnly) : true,
      tenantId: found?.tenantId || 'common',
      teamId: found?.teamId || '',
      keyId: found?.keyId || '',
    });
  }, []);

  const loadPolicyAndAudit = useCallback(async () => {
    const secRes = await apiRequest<{ security: SecurityConfig; tlsStatus?: TLSStatus }>('/api/security/config');
    setConfig(secRes.security);
    setTls(secRes.tlsStatus || null);
    setTurnstileSecretInput('');
    setClearTurnstileSecret(false);
    const ent = (secRes.security.securityEntrance || '').trim();
    setEntranceEnabled(ent.length > 0);
    setEntranceInput(ent);
  }, []);

  const loadOAuth = useCallback(async (targetProvider?: string) => {
    const res = await apiRequest<{
      providers?: OAuthProviderConfigItem[];
      bindings?: BoundOAuthAccountItem[];
      boundAccounts?: BoundOAuthAccountItem[];
    }>('/api/security/oauth');
    const list = res.providers || [];
    setOauthProviders(list);
    setOauthBindings(res.bindings || res.boundAccounts || []);
    hydrateOAuthForm(list, targetProvider || selectedProvider);
  }, [hydrateOAuthForm, selectedProvider]);

  const loadRedis = useCallback(async () => {
    const res = await apiRequest<{ config?: RedisConfigItem; status?: RedisLiveStatus }>('/api/system/redis/config');
    if (res.config) {
      setRedisConfig({
        enabled: Boolean(res.config.enabled),
        host: res.config.host || '127.0.0.1',
        port: res.config.port || 6379,
        db: res.config.db ?? 0,
        username: res.config.username || '',
        tls: Boolean(res.config.tls),
        keyPrefix: res.config.keyPrefix || 'netpulse:',
        useForSessions: Boolean(res.config.useForSessions),
        useForCache: Boolean(res.config.useForCache),
        useForRateLimit: Boolean(res.config.useForRateLimit),
        hasPassword: res.config.hasPassword,
        passwordPreview: res.config.passwordPreview,
      });
    }
    setRedisStatus(res.status || null);
    setRedisPassword('');
    setClearRedisPassword(false);
  }, []);

  useEffect(() => {
    void loadPolicyAndAudit();
    void loadOAuth('wimotek').catch(() => {});
    void loadRedis().catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // ---- Handlers: Policy / Entrance / TLS / Password ----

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

  const saveSecurityConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!config) return;
    const cleanEntrance = entranceEnabled ? entranceInput.trim().replace(/^\/+|\/+$/g, '') : '';
    if (entranceEnabled && !/^[A-Za-z0-9_-]{4,64}$/.test(cleanEntrance)) {
      notify('安全入口路径仅支持 4-64 位字母、数字、下划线或连字符', 'error');
      return;
    }
    setSavingPolicy(true);
    try {
      const selectedVerifyMode =
        config.humanVerifyMode === 'captcha' || config.humanVerifyMode === 'turnstile' || config.humanVerifyMode === 'both'
          ? config.humanVerifyMode
          : config.turnstileEnabled
          ? 'turnstile'
          : 'captcha';
      const payload: Record<string, unknown> = {
        ...config,
        securityEntrance: cleanEntrance,
        humanVerifyMode: selectedVerifyMode,
        turnstileEnabled: selectedVerifyMode === 'turnstile' || selectedVerifyMode === 'both',
        turnstileSiteKey: (config.turnstileSiteKey || '').trim(),
        turnstileTheme: config.turnstileTheme || 'auto',
        turnstileMode: config.turnstileMode || 'always',
      };
      if (clearTurnstileSecret) {
        payload.turnstileSecretKey = '';
      } else if (turnstileSecretInput.trim()) {
        payload.turnstileSecretKey = turnstileSecretInput.trim();
      } else {
        delete payload.turnstileSecretKey;
      }
      const res = await apiRequest<{ security: SecurityConfig }>('/api/security/config', {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      setConfig(res.security);
      setTurnstileSecretInput('');
      setClearTurnstileSecret(false);
      setEntranceEnabled(!!res.security.securityEntrance);
      setEntranceInput(res.security.securityEntrance || '');
      notify(
        res.security.securityEntrance
          ? `安全入口已启用：${window.location.origin}/${res.security.securityEntrance}（当前浏览器已自动放行）`
          : '安全策略已保存（安全入口已关闭）',
        'success'
      );
      await loadPolicyAndAudit();
    } catch (err) {
      notify(err instanceof Error ? err.message : '保存安全配置失败', 'error');
    } finally {
      setSavingPolicy(false);
    }
  };

  const changeCredentials = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pwdForm.currentPassword) {
      notify('请输入当前管理员密码', 'error');
      return;
    }
    if (!pwdForm.newUsername.trim() && !pwdForm.newPassword) {
      notify('请至少填写新用户名或新密码', 'error');
      return;
    }
    if (pwdForm.newPassword) {
      if (pwdForm.newPassword.length < 8) {
        notify('新密码长度至少需要 8 位', 'error');
        return;
      }
      if (pwdForm.newPassword !== pwdForm.confirmPassword) {
        notify('两次输入的新密码不一致', 'error');
        return;
      }
    }
    try {
      const res = await apiRequest<{ username?: string; usernameChanged?: boolean; passwordChanged?: boolean }>(
        '/api/auth/credentials',
        {
          method: 'POST',
          body: JSON.stringify({
            currentPassword: pwdForm.currentPassword,
            newUsername: pwdForm.newUsername.trim() || undefined,
            newPassword: pwdForm.newPassword || undefined,
          }),
        }
      );
      setPwdForm({ currentPassword: '', newUsername: '', newPassword: '', confirmPassword: '' });
      notify(
        `管理员凭据已更新${res.username ? `（当前账号: ${res.username}）` : ''}，其余设备会话已自动吊销`,
        'success'
      );
      await loadPolicyAndAudit();
    } catch (err) {
      notify(err instanceof Error ? err.message : '修改管理员凭据失败', 'error');
    }
  };

  const generateSelfSigned = async () => {
    notify('正在生成 ECDSA P-256 自签名 TLS 证书...', 'info');
    try {
      const res = await apiRequest<{ message?: string; status?: TLSStatus }>('/api/tls/self-signed', {
        method: 'POST',
        body: JSON.stringify({ commonName: window.location.hostname || 'localhost', days: 365 }),
      });
      if (res.status) setTls(res.status);
      notify(res.message || '自签名证书已生成并热加载', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : '生成证书失败', 'error');
    }
  };

  const reloadTls = async () => {
    try {
      const res = await apiRequest<{ message?: string; status?: TLSStatus }>('/api/tls/reload', {
        method: 'POST',
        body: '{}',
      });
      if (res.status) setTls(res.status);
      notify(res.message || 'TLS 证书已热重载', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : '热重载失败', 'error');
    }
  };

  // ---- Handlers: OAuth / OIDC ----

  const selectOAuthProvider = (providerId: string) => {
    setSelectedProvider(providerId);
    hydrateOAuthForm(oauthProviders, providerId);
  };

  const saveOAuthProvider = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingOAuth(true);
    try {
      const payload: Record<string, unknown> = {
        enabled: oauthForm.enabled,
        clientId: oauthForm.clientId.trim(),
      };
      if (oauthForm.clientSecret.trim()) {
        payload.clientSecret = oauthForm.clientSecret.trim();
      }
      if (selectedProvider === 'wimotek') {
        payload.issuerUrl = oauthForm.issuerUrl.trim();
        payload.redirectUri = oauthForm.redirectUri.trim();
        payload.directLogin = oauthForm.directLogin;
        payload.allowNewUserRegistration = oauthForm.allowNewUserRegistration;
        payload.adminEmail = oauthForm.adminEmail.trim();
        payload.restrictToBoundOnly = oauthForm.restrictToBoundOnly;
      }
      if (selectedProvider === 'microsoft') {
        payload.tenantId = oauthForm.tenantId.trim() || 'common';
      }
      if (selectedProvider === 'apple') {
        payload.teamId = oauthForm.teamId.trim();
        payload.keyId = oauthForm.keyId.trim();
        if (oauthForm.privateKey.trim()) {
          payload.privateKey = oauthForm.privateKey.trim();
        }
      }
      await apiRequest(`/api/security/oauth/${selectedProvider}`, {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      notify(`已保存 ${selectedProvider.toUpperCase()} OAuth/OIDC 配置`, 'success');
      await loadOAuth(selectedProvider);
    } catch (err) {
      notify(err instanceof Error ? err.message : '保存 OAuth 配置失败', 'error');
    } finally {
      setSavingOAuth(false);
    }
  };

  const verifyAndLinkOAuthProvider = async () => {
    setLinkingOAuth(true);
    try {
      const res = await apiRequest<{ ok?: boolean; summary?: string }>(
        `/api/security/oauth/${selectedProvider}/link`,
        { method: 'POST', body: '{}' }
      );
      notify(res.summary || `${selectedProvider.toUpperCase()} 已通过联通性校验并启用`, 'success');
      await loadOAuth(selectedProvider);
    } catch (err) {
      notify(err instanceof Error ? err.message : '校验 OAuth 提供商失败', 'error');
    } finally {
      setLinkingOAuth(false);
    }
  };

  const unbindOAuthAccount = async (item: BoundOAuthAccountItem) => {
    try {
      await apiRequest(`/api/security/oauth/bindings/${encodeURIComponent(item.id)}`, {
        method: 'DELETE',
      });
      notify(`已解绑 ${item.provider.toUpperCase()} 账号 (${item.email || item.subject})`, 'success');
      await loadOAuth(selectedProvider);
    } catch (err) {
      notify(err instanceof Error ? err.message : '解绑失败', 'error');
    }
  };

  // ---- Handlers: Redis ----

  const testRedisConnection = async () => {
    setTestingRedis(true);
    try {
      const res = await apiRequest<{ ok?: boolean; status?: RedisLiveStatus }>('/api/system/redis/test', {
        method: 'POST',
        body: JSON.stringify({
          host: redisConfig.host.trim(),
          port: Number(redisConfig.port) || 6379,
          db: Number(redisConfig.db) || 0,
          username: redisConfig.username?.trim() || '',
          password: redisPassword || '',
          tls: redisConfig.tls,
        }),
      });
      if (res.status) setRedisStatus(res.status);
      notify(
        `Redis 连通性测试成功${res.status?.latencyMs !== undefined ? `（${res.status.latencyMs}ms）` : ''}${res.status?.version ? ` · v${res.status.version}` : ''}`,
        'success'
      );
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Redis 连接测试失败', 'error');
    } finally {
      setTestingRedis(false);
    }
  };

  const saveRedisConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingRedis(true);
    try {
      const payload: Record<string, unknown> = {
        enabled: redisConfig.enabled,
        host: redisConfig.host.trim() || '127.0.0.1',
        port: Number(redisConfig.port) || 6379,
        db: Number(redisConfig.db) || 0,
        username: redisConfig.username?.trim() || '',
        clearPassword: clearRedisPassword,
        tls: redisConfig.tls,
        keyPrefix: redisConfig.keyPrefix.trim() || 'netpulse:',
        useForSessions: redisConfig.useForSessions,
        useForCache: redisConfig.useForCache,
        useForRateLimit: redisConfig.useForRateLimit,
      };
      if (redisPassword) {
        payload.password = redisPassword;
      }
      const res = await apiRequest<{ ok?: boolean; warning?: string; config?: RedisConfigItem; status?: RedisLiveStatus }>(
        '/api/system/redis/config',
        { method: 'PUT', body: JSON.stringify(payload) }
      );
      if (res.config) setRedisConfig(res.config);
      if (res.status) setRedisStatus(res.status);
      setRedisPassword('');
      setClearRedisPassword(false);
      if (res.warning) {
        notify(`配置已保存，但连接重连告警：${res.warning}`, 'error');
      } else {
        notify(redisConfig.enabled ? 'Redis 配置已保存并已连接生效' : 'Redis 后端已保存（当前使用内存/本地模式）', 'success');
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : '保存 Redis 配置失败', 'error');
    } finally {
      setSavingRedis(false);
    }
  };

  const flushRedisCache = async () => {
    try {
      const res = await apiRequest<{ ok?: boolean; deleted?: number }>('/api/system/redis/flush-cache', {
        method: 'POST',
        body: '{}',
      });
      notify(`已清理前缀缓存，删除 ${res.deleted ?? 0} 个键`, 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : '清空缓存失败', 'error');
    }
  };

  const currentProviderObj = oauthProviders.find((p) => p.provider === selectedProvider);
  const currentCallbackUri =
    currentProviderObj?.callbackUri ||
    currentProviderObj?.callbackUrl ||
    (selectedProvider === 'wimotek'
      ? `${window.location.origin}/auth/callback`
      : `${window.location.origin}/api/auth/oauth/${selectedProvider}/callback`);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">安全、认证与系统设置</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            管理安全入口、Cloudflare Turnstile、防爆破与 HTTPS TLS、OAuth/OIDC 单点登录与可选 Redis 后端（审计日志已独立至左侧菜单）
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 p-1">
          {[
            { id: 'policy' as const, label: '安全入口与策略', icon: Lock },
            { id: 'oauth' as const, label: `OAuth / SSO (${oauthProviders.filter((p) => p.enabled).length})`, icon: Key },
            { id: 'redis' as const, label: 'Redis 后端', icon: Database },
          ].map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`h-8 px-3 rounded-md text-xs font-medium inline-flex items-center gap-1.5 transition-colors ${
                  active
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                {item.label}
              </button>
            );
          })}
        </div>
      </div>

      {feedback && (
        <div
          className={`rounded-md border px-4 py-2.5 text-xs flex items-center justify-between gap-2 ${
            feedback.type === 'error'
              ? 'border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 text-red-800 dark:text-red-200'
              : feedback.type === 'success'
              ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-200'
              : 'border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 text-blue-800 dark:text-blue-200'
          }`}
        >
          <span>{feedback.text}</span>
          <button type="button" onClick={() => setFeedback(null)} className="hover:underline shrink-0">
            关闭
          </button>
        </div>
      )}

      {/* ==================== TAB 1: POLICY / ENTRANCE / TLS / PASSWORD ==================== */}
      {tab === 'policy' && (
        <div className="space-y-5">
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
                        onClick={() => void copyText('entrance', fullEntranceUrl)}
                        className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs inline-flex items-center gap-1 shrink-0"
                      >
                        {copiedKey === 'entrance' ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                        {copiedKey === 'entrance' ? '已复制' : '复制地址'}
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
                  登录防爆破、PoW 与限流策略
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 text-xs">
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
                    <label className="block text-slate-500 dark:text-slate-400 mb-1">PoW 工作量证明难度 (1-4)</label>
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
                  <div>
                    <label className="block text-slate-500 dark:text-slate-400 mb-1">限流统计窗口 (秒)</label>
                    <input
                      type="number"
                      min={10}
                      max={3600}
                      value={config.rateLimitWindowSec ?? 60}
                      onChange={(e) => setConfig({ ...config, rateLimitWindowSec: Number(e.target.value) || 60 })}
                      className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-500 dark:text-slate-400 mb-1">窗口内最大请求数</label>
                    <input
                      type="number"
                      min={5}
                      max={1000}
                      value={config.rateLimitMaxRequests ?? 30}
                      onChange={(e) => setConfig({ ...config, rateLimitMaxRequests: Number(e.target.value) || 30 })}
                      className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-100 dark:border-slate-800">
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
                    disabled={savingPolicy}
                    className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-xs font-medium inline-flex items-center gap-1.5"
                  >
                    <Save className="w-3.5 h-3.5" />
                    {savingPolicy ? '保存中...' : '保存安全配置'}
                  </button>
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h3 className="text-sm font-semibold flex items-center gap-2">
                      <ShieldCheck className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                      登录人机验证策略（混淆验证码 / Cloudflare Turnstile 二选一）
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                      建议在「高强度混淆矢量验证码」与「Cloudflare Turnstile」之间二选一以兼顾安全性与登录体验；若 Turnstile 密钥未配置完整，系统将自动回退至混淆验证码避免锁定管理员。
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
                  {([
                    {
                      id: 'captcha' as const,
                      title: '仅混淆矢量验证码',
                      desc: '零外部依赖，适合内网/离线环境；采用无文本矢量路径 + 湍流扭曲 + 干扰曲线与 PoW。',
                    },
                    {
                      id: 'turnstile' as const,
                      title: '仅 Cloudflare Turnstile（推荐）',
                      desc: '公网部署首选，有效拦截自动化脚本与 AI 识别；无需用户输入图形码。',
                    },
                    {
                      id: 'both' as const,
                      title: '双重验证（叠加）',
                      desc: '同时校验混淆验证码与 Turnstile，适合极高安全敏感场景。',
                    },
                  ]).map((opt) => {
                    const currentMode = config.humanVerifyMode || (config.turnstileEnabled ? 'turnstile' : 'captcha');
                    const active = currentMode === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() =>
                          setConfig({
                            ...config,
                            humanVerifyMode: opt.id,
                            turnstileEnabled: opt.id === 'turnstile' || opt.id === 'both',
                          })
                        }
                        className={`text-left rounded-md border p-3 transition-colors ${
                          active
                            ? 'border-blue-500 bg-blue-50/60 dark:bg-blue-950/35'
                            : 'border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 hover:border-slate-300 dark:hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-xs font-semibold">
                          <span className={active ? 'text-blue-700 dark:text-blue-300' : 'text-slate-900 dark:text-slate-100'}>
                            {opt.title}
                          </span>
                          <span
                            className={`w-3.5 h-3.5 rounded-full border flex items-center justify-center shrink-0 ${
                              active ? 'border-blue-600 bg-blue-600' : 'border-slate-300 dark:border-slate-600'
                            }`}
                          >
                            {active && <span className="w-1.5 h-1.5 rounded-full bg-white" />}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1.5 leading-relaxed">
                          {opt.desc}
                        </p>
                      </button>
                    );
                  })}
                </div>

                {((config.humanVerifyMode || (config.turnstileEnabled ? 'turnstile' : 'captcha')) !== 'captcha') &&
                  (!config.turnstileSiteKey?.trim() || (!config.hasTurnstileSecret && !turnstileSecretInput.trim()) || clearTurnstileSecret) && (
                    <div className="rounded-md border border-amber-200 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/30 px-3 py-2 text-xs text-amber-800 dark:text-amber-200">
                      当前未完整填写 Turnstile Site Key 与 Secret Key，保存后服务端将暂时自动回退使用混淆矢量验证码，直至配置完成。
                    </div>
                  )}

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs pt-2 border-t border-slate-100 dark:border-slate-800">
                  <div>
                    <label className="block text-slate-500 dark:text-slate-400 mb-1">Site Key（客户端公钥）</label>
                    <input
                      type="text"
                      value={config.turnstileSiteKey || ''}
                      onChange={(e) => setConfig({ ...config, turnstileSiteKey: e.target.value })}
                      placeholder="0x4AAAAAAA..."
                      className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-500 dark:text-slate-400 mb-1">
                      Secret Key（服务端密钥）{' '}
                      {config.hasTurnstileSecret && !clearTurnstileSecret && (
                        <span className="text-emerald-600 dark:text-emerald-400 font-mono">
                          (已保存 {config.turnstileSecretPreview || '****'}，留空保持不变)
                        </span>
                      )}
                    </label>
                    <div className="flex items-center gap-2">
                      <input
                        type="password"
                        value={turnstileSecretInput}
                        onChange={(e) => {
                          setTurnstileSecretInput(e.target.value);
                          if (e.target.value) setClearTurnstileSecret(false);
                        }}
                        placeholder={config.hasTurnstileSecret ? '留空则保留现有密钥' : '0x4AAAAAAA...'}
                        className="flex-1 h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                      {config.hasTurnstileSecret && (
                        <button
                          type="button"
                          onClick={() => {
                            setClearTurnstileSecret((v) => !v);
                            setTurnstileSecretInput('');
                          }}
                          className={`h-9 px-2.5 rounded-md border text-xs inline-flex items-center gap-1 shrink-0 ${
                            clearTurnstileSecret
                              ? 'border-red-300 bg-red-50 text-red-700 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-300'
                              : 'border-slate-200 dark:border-slate-700 text-slate-500 hover:bg-slate-50 dark:hover:bg-slate-800'
                          }`}
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          {clearTurnstileSecret ? '待清除' : '清除'}
                        </button>
                      )}
                    </div>
                  </div>
                  <div>
                    <label className="block text-slate-500 dark:text-slate-400 mb-1">触发模式</label>
                    <select
                      value={config.turnstileMode || 'always'}
                      onChange={(e) => setConfig({ ...config, turnstileMode: e.target.value as 'always' | 'after_failures' })}
                      className="w-full h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                    >
                      <option value="always">每次登录均验证（推荐）</option>
                      <option value="after_failures">仅登录失败后触发（找回密码始终触发）</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-500 dark:text-slate-400 mb-1">组件外观主题</label>
                    <select
                      value={config.turnstileTheme || 'auto'}
                      onChange={(e) => setConfig({ ...config, turnstileTheme: e.target.value as 'auto' | 'light' | 'dark' })}
                      className="w-full h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                    >
                      <option value="auto">跟随系统 (Auto)</option>
                      <option value="light">浅色 (Light)</option>
                      <option value="dark">深色 (Dark)</option>
                    </select>
                  </div>
                </div>

                <div className="flex justify-end pt-1">
                  <button
                    type="submit"
                    disabled={savingPolicy}
                    className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-xs font-medium inline-flex items-center gap-1.5"
                  >
                    <Save className="w-3.5 h-3.5" />
                    {savingPolicy ? '保存中...' : '保存 Turnstile 设置'}
                  </button>
                </div>
              </div>
            </form>
          )}

          {/* TLS + Admin Credentials */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
              <h3 className="text-sm font-semibold">HTTPS / TLS 证书热管理</h3>
              <div className="text-xs text-slate-500 dark:text-slate-400 font-mono space-y-1.5">
                <div>HTTPS 端口: {tls?.httpsListening ? `:${tls.httpsPort} (已监听)` : '未开启'}</div>
                <div>证书目录: {tls?.certDir || '/certs'}</div>
                <div>当前状态: {tls?.hasCert ? `有效（剩余 ${tls.daysRemaining ?? '-'} 天）` : '未加载证书'}</div>
                {tls?.subject && <div>主体 CN: {tls.subject}</div>}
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

            <form
              onSubmit={changeCredentials}
              className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3"
            >
              <h3 className="text-sm font-semibold flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-slate-500" />
                修改管理员用户名与密码
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <input
                  type="password"
                  placeholder="当前密码 *"
                  value={pwdForm.currentPassword}
                  onChange={(e) => setPwdForm({ ...pwdForm, currentPassword: e.target.value })}
                  className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                />
                <input
                  type="text"
                  placeholder="新用户名（可选，留空保持不变）"
                  value={pwdForm.newUsername}
                  onChange={(e) => setPwdForm({ ...pwdForm, newUsername: e.target.value })}
                  className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                />
                <input
                  type="password"
                  placeholder="新密码 (至少 8 位，可选)"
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
              <div className="flex items-center justify-between pt-1">
                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                  更新凭据后将自动吊销其他活跃会话
                </span>
                <button
                  type="submit"
                  className="h-8 px-3.5 rounded-md bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 text-xs font-medium"
                >
                  更新凭据
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ==================== TAB 2: OAUTH / OIDC SSO ==================== */}
      {tab === 'oauth' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* Provider list */}
            <div className="lg:col-span-4 space-y-2">
              {OAUTH_PROVIDER_META.map((meta) => {
                const cfg = oauthProviders.find((p) => p.provider === meta.id);
                const active = selectedProvider === meta.id;
                return (
                  <button
                    key={meta.id}
                    type="button"
                    onClick={() => selectOAuthProvider(meta.id)}
                    className={`w-full text-left rounded-lg border p-3.5 transition-colors ${
                      active
                        ? 'border-blue-500 bg-blue-50/50 dark:bg-blue-950/25'
                        : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold">{meta.label}</span>
                      <span
                        className={`text-[11px] font-mono px-1.5 py-0.5 rounded ${
                          cfg?.enabled
                            ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-700 dark:text-emerald-300'
                            : 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {cfg?.enabled ? '已启用' : '未启用'}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1 line-clamp-2">{meta.desc}</p>
                    <div className="mt-2 flex items-center gap-3 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      <span>{meta.badge}</span>
                      <span>已绑定 {cfg?.boundCount ?? 0}</span>
                      {cfg?.envManaged && <span className="text-amber-600 dark:text-amber-400">ENV 托管</span>}
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Provider Config Form */}
            <form
              onSubmit={saveOAuthProvider}
              className="lg:col-span-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-100 dark:border-slate-800">
                <div>
                  <h3 className="text-sm font-semibold">
                    {OAUTH_PROVIDER_META.find((m) => m.id === selectedProvider)?.label} 配置
                  </h3>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                    密钥使用 AES-256-GCM 加密落盘；严格模式仅允许显式绑定过的账号登录，禁止按邮箱自动匹配
                  </p>
                </div>
                <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
                  <input
                    type="checkbox"
                    checked={oauthForm.enabled}
                    onChange={(e) => setOauthForm({ ...oauthForm, enabled: e.target.checked })}
                    className="w-4 h-4 rounded accent-blue-600"
                  />
                  <span>启用该提供商</span>
                </label>
              </div>

              {/* Callback URI banner */}
              <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <span className="text-slate-500 dark:text-slate-400 mr-2">回调地址 (Callback URI):</span>
                  <code className="font-mono text-blue-600 dark:text-blue-400 break-all">{currentCallbackUri}</code>
                </div>
                <button
                  type="button"
                  onClick={() => void copyText('oauth-cb', currentCallbackUri)}
                  className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs inline-flex items-center gap-1 shrink-0"
                >
                  {copiedKey === 'oauth-cb' ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedKey === 'oauth-cb' ? '已复制' : '复制'}
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="block text-slate-500 dark:text-slate-400 mb-1">Client ID</label>
                  <input
                    type="text"
                    value={oauthForm.clientId}
                    onChange={(e) => setOauthForm({ ...oauthForm, clientId: e.target.value })}
                    placeholder="填写 Wimotek OAuth Client ID"
                    className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>

                <div>
                  <label className="block text-slate-500 dark:text-slate-400 mb-1">
                    Client Secret{' '}
                    {(currentProviderObj?.hasClientSecret || currentProviderObj?.hasSecret) && (
                      <span className="text-emerald-600 dark:text-emerald-400 font-mono">
                        (已保存 {currentProviderObj.secretPreview || '****'}，留空保持不变)
                      </span>
                    )}
                  </label>
                  <input
                    type="password"
                    value={oauthForm.clientSecret}
                    onChange={(e) => setOauthForm({ ...oauthForm, clientSecret: e.target.value })}
                    placeholder="留空则不修改已有密钥"
                    className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>

                <div>
                  <label className="block text-slate-500 dark:text-slate-400 mb-1">OIDC Issuer URL</label>
                  <input
                    type="url"
                    value={oauthForm.issuerUrl}
                    onChange={(e) => setOauthForm({ ...oauthForm, issuerUrl: e.target.value })}
                    placeholder="https://auth.wimotek.com"
                    className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 dark:text-slate-400 mb-1">自定义 Redirect URI（可选）</label>
                  <input
                    type="url"
                    value={oauthForm.redirectUri}
                    onChange={(e) => setOauthForm({ ...oauthForm, redirectUri: e.target.value })}
                    placeholder={currentCallbackUri}
                    className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="block text-slate-500 dark:text-slate-400 mb-1">管理员邮箱（可选）</label>
                  <input
                    type="email"
                    value={oauthForm.adminEmail}
                    onChange={(e) => setOauthForm({ ...oauthForm, adminEmail: e.target.value })}
                    placeholder="admin@example.com"
                    className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div className="sm:col-span-2 flex flex-wrap gap-5 pt-1">
                  <label className="inline-flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={oauthForm.restrictToBoundOnly}
                      onChange={(e) => setOauthForm({ ...oauthForm, restrictToBoundOnly: e.target.checked })}
                      className="w-4 h-4 rounded accent-blue-600"
                    />
                    <span>仅允许已绑定本地账号登录</span>
                  </label>
                  <label className="inline-flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={oauthForm.allowNewUserRegistration}
                      onChange={(e) => setOauthForm({ ...oauthForm, allowNewUserRegistration: e.target.checked })}
                      className="w-4 h-4 rounded accent-blue-600"
                    />
                    <span>允许首次 OAuth 登录时自助注册新用户</span>
                  </label>
                  <label className="inline-flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={oauthForm.directLogin}
                      onChange={(e) => setOauthForm({ ...oauthForm, directLogin: e.target.checked })}
                      className="w-4 h-4 rounded accent-blue-600"
                    />
                    <span>登录页自动跳转 OIDC (Direct Login)</span>
                  </label>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-end gap-2 pt-2 border-t border-slate-100 dark:border-slate-800">
                <button
                  type="button"
                  disabled={linkingOAuth}
                  onClick={() => void verifyAndLinkOAuthProvider()}
                  className="h-9 px-3.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
                >
                  <Link2 className="w-3.5 h-3.5" />
                  {linkingOAuth ? '校验中...' : '校验并一键启用'}
                </button>
                <button
                  type="submit"
                  disabled={savingOAuth}
                  className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-xs font-medium inline-flex items-center gap-1.5"
                >
                  <Save className="w-3.5 h-3.5" />
                  {savingOAuth ? '保存中...' : '保存配置'}
                </button>
              </div>
            </form>
          </div>

          {/* Bound Wimotek OAuth Accounts Table */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold">
                Wimotek OAuth 已绑定账号 ({oauthBindings.filter((b) => b.provider === 'wimotek').length})
              </h3>
              <button
                type="button"
                onClick={() => void loadOAuth('wimotek')}
                className="text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 inline-flex items-center gap-1"
              >
                <RefreshCw className="w-3.5 h-3.5" /> 刷新
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">提供商</th>
                    <th className="py-2.5 px-4 font-medium">Wimotek 身份 (Email / Subject)</th>
                    <th className="py-2.5 px-4 font-medium">本地映射账号</th>
                    <th className="py-2.5 px-4 font-medium">绑定时间 / 最近登录</th>
                    <th className="py-2.5 px-4 font-medium text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                  {oauthBindings.filter((b) => b.provider === 'wimotek').length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-8 text-center text-slate-400">
                        暂无已绑定的 Wimotek OAuth 账号
                      </td>
                    </tr>
                  ) : (
                    oauthBindings
                      .filter((b) => b.provider === 'wimotek')
                      .map((b) => (
                      <tr key={b.id}>
                        <td className="py-2.5 px-4 font-mono uppercase">{b.provider}</td>
                        <td className="py-2.5 px-4">
                          <div className="font-medium">{b.displayName || b.email || b.subject}</div>
                          <div className="text-[11px] font-mono text-slate-500">{b.email || b.subject}</div>
                        </td>
                        <td className="py-2.5 px-4 font-mono">
                          {b.linkedUsername || 'admin'}
                          {b.role && <span className="ml-1.5 text-[11px] text-slate-400">({b.role})</span>}
                        </td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500">
                          <div>{b.boundAt ? new Date(b.boundAt).toLocaleString() : '-'}</div>
                          {b.lastLoginAt && (
                            <div className="text-[11px]">最近: {new Date(b.lastLoginAt).toLocaleString()}</div>
                          )}
                        </td>
                        <td className="py-2.5 px-4 text-right">
                          <button
                            type="button"
                            onClick={() => void unbindOAuthAccount(b)}
                            className="h-7 px-2.5 rounded border border-red-200 dark:border-red-900/60 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 inline-flex items-center gap-1"
                          >
                            <Unlink className="w-3 h-3" /> 解绑
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ==================== TAB 3: OPTIONAL REDIS BACKEND ==================== */}
      {tab === 'redis' && (
        <div className="space-y-5">
          {/* Status Banner */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              {redisStatus?.connected ? (
                <CheckCircle2 className="w-5 h-5 text-emerald-500 shrink-0" />
              ) : (
                <AlertCircle className="w-5 h-5 text-slate-400 shrink-0" />
              )}
              <div className="text-xs">
                <div className="font-semibold">
                  {redisStatus?.connected
                    ? `Redis 已连接${redisStatus.version ? ` (v${redisStatus.version})` : ''}`
                    : redisConfig.enabled
                    ? 'Redis 未连接（已自动降级到本地内存）'
                    : 'Redis 后端未启用（当前使用原生内存/本地存储）'}
                </div>
                <div className="text-slate-500 dark:text-slate-400 font-mono mt-0.5">
                  模式: {redisStatus?.mode || (redisConfig.enabled ? 'redis' : 'memory')}
                  {redisStatus?.latencyMs !== undefined && ` · 延迟 ${redisStatus.latencyMs}ms`}
                  {redisStatus?.error && ` · 错误: ${redisStatus.error}`}
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void loadRedis()}
                className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs inline-flex items-center gap-1.5"
              >
                <RefreshCw className="w-3.5 h-3.5" /> 刷新状态
              </button>
              <button
                type="button"
                onClick={() => void flushRedisCache()}
                className="h-8 px-3 rounded-md border border-amber-200 dark:border-amber-900/60 text-amber-700 dark:text-amber-300 hover:bg-amber-50 dark:hover:bg-amber-950/30 text-xs inline-flex items-center gap-1.5"
              >
                <Eraser className="w-3.5 h-3.5" /> 清空前缀缓存
              </button>
            </div>
          </div>

          <form
            onSubmit={saveRedisConfig}
            className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4"
          >
            <div className="flex items-center justify-between pb-3 border-b border-slate-100 dark:border-slate-800">
              <div>
                <h3 className="text-sm font-semibold">可选 Redis 连接与用途配置</h3>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                  开启后可将登录会话、响应缓存与防爆破限流计数托管至外部 Redis 实例
                </p>
              </div>
              <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={redisConfig.enabled}
                  onChange={(e) => setRedisConfig({ ...redisConfig, enabled: e.target.checked })}
                  className="w-4 h-4 rounded accent-blue-600"
                />
                <span>启用 Redis 后端</span>
              </label>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
              <div className="lg:col-span-2">
                <label className="block text-slate-500 dark:text-slate-400 mb-1">主机地址 (Host)</label>
                <input
                  type="text"
                  value={redisConfig.host}
                  onChange={(e) => setRedisConfig({ ...redisConfig, host: e.target.value })}
                  placeholder="127.0.0.1"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">端口 (Port)</label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={redisConfig.port}
                  onChange={(e) => setRedisConfig({ ...redisConfig, port: Number(e.target.value) || 6379 })}
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">数据库编号 (DB 0-15)</label>
                <input
                  type="number"
                  min={0}
                  max={15}
                  value={redisConfig.db}
                  onChange={(e) => setRedisConfig({ ...redisConfig, db: Number(e.target.value) || 0 })}
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                />
              </div>

              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">ACL 用户名（可选）</label>
                <input
                  type="text"
                  value={redisConfig.username || ''}
                  onChange={(e) => setRedisConfig({ ...redisConfig, username: e.target.value })}
                  placeholder="default"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">
                  密码{' '}
                  {redisConfig.hasPassword && (
                    <span className="text-emerald-600 dark:text-emerald-400 font-mono">
                      (已保存 {redisConfig.passwordPreview || '****'})
                    </span>
                  )}
                </label>
                <input
                  type="password"
                  value={redisPassword}
                  onChange={(e) => setRedisPassword(e.target.value)}
                  placeholder="留空保持不变"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">Key 前缀</label>
                <input
                  type="text"
                  value={redisConfig.keyPrefix}
                  onChange={(e) => setRedisConfig({ ...redisConfig, keyPrefix: e.target.value })}
                  placeholder="netpulse:"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div className="flex items-end gap-4 pb-2">
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={redisConfig.tls}
                    onChange={(e) => setRedisConfig({ ...redisConfig, tls: e.target.checked })}
                    className="w-4 h-4 rounded accent-blue-600"
                  />
                  <span>启用 TLS</span>
                </label>
                {redisConfig.hasPassword && (
                  <label className="inline-flex items-center gap-2 cursor-pointer text-amber-600 dark:text-amber-400">
                    <input
                      type="checkbox"
                      checked={clearRedisPassword}
                      onChange={(e) => setClearRedisPassword(e.target.checked)}
                      className="w-4 h-4 rounded accent-amber-600"
                    />
                    <span>清除密码</span>
                  </label>
                )}
              </div>
            </div>

            <div className="flex flex-wrap gap-5 pt-2 border-t border-slate-100 dark:border-slate-800 text-xs">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={redisConfig.useForSessions}
                  onChange={(e) => setRedisConfig({ ...redisConfig, useForSessions: e.target.checked })}
                  className="w-4 h-4 rounded accent-blue-600"
                />
                <span>用于会话持久化 (Sessions)</span>
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={redisConfig.useForCache}
                  onChange={(e) => setRedisConfig({ ...redisConfig, useForCache: e.target.checked })}
                  className="w-4 h-4 rounded accent-blue-600"
                />
                <span>用于热数据缓存 (Cache)</span>
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={redisConfig.useForRateLimit}
                  onChange={(e) => setRedisConfig({ ...redisConfig, useForRateLimit: e.target.checked })}
                  className="w-4 h-4 rounded accent-blue-600"
                />
                <span>用于防爆破限流计数 (Rate Limit)</span>
              </label>
            </div>

            <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
              <button
                type="button"
                disabled={testingRedis}
                onClick={() => void testRedisConnection()}
                className="h-9 px-3.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
              >
                <PlugZap className="w-3.5 h-3.5" />
                {testingRedis ? '测试中...' : '测试连接'}
              </button>
              <button
                type="submit"
                disabled={savingRedis}
                className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-xs font-medium inline-flex items-center gap-1.5"
              >
                <Save className="w-3.5 h-3.5" />
                {savingRedis ? '保存中...' : '保存并重连'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
