import React, { useEffect, useState, useCallback } from 'react';
import {
  Settings,
  Shield,
  Lock,
  Copy,
  Check,
  Shuffle,
  Save,
  RefreshCw,
  Terminal,
  Trash2,
  Key,
  Database,
  Link2,
  PlugZap,
  Eraser,
  CheckCircle2,
  AlertCircle,
  ShieldCheck,
  Mail,
  Send,
  Archive,
  Users,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type {
  NavSection,
  OAuthProviderConfigItem,
  PanelGeneralSettings,
  PanelNetworkCertOption,
  PanelNetworkConfig,
  RedisConfigItem,
  SecurityConfig,
  SmtpConfigItem,
  TLSStatus,
} from '../types';
import type { ThemePreference } from '../lib/theme';
import { FloatingNotice } from './FloatingNotice';
import { BackupMigrationPanel } from './BackupMigrationPanel';
import { HelpTip } from './HelpTip';

type SettingsTab = 'general' | 'security' | 'smtp' | 'oauth' | 'migration' | 'redis';

interface RedisLiveStatus {
  connected: boolean;
  mode?: string;
  latencyMs?: number;
  version?: string;
  error?: string;
}

interface SecurityViewProps {
  themePref?: ThemePreference;
  onChangeTheme?: (pref: ThemePreference) => void;
  onNavigate?: (section: NavSection) => void;
  onSettingsChanged?: () => void;
}

const DEFAULT_GENERAL: PanelGeneralSettings = {
  siteTitle: 'NetPulse',
  siteSubtitle: 'Self-Hosted Cloud & DNS Console',
  language: 'zh-CN',
  theme: 'system',
  allowSelfRegister: true,
  requireEmailVerifyOnRegister: true,
  requireEmailVerifyOnChange: true,
};

export const SecurityView: React.FC<SecurityViewProps> = ({
  themePref = 'system',
  onChangeTheme,
  onNavigate,
  onSettingsChanged,
}) => {
  const [tab, setTab] = useState<SettingsTab>('general');
  const [feedback, setFeedback] = useState<{ type: 'info' | 'success' | 'error'; text: string } | null>(null);
  const [copiedKey, setCopiedKey] = useState('');

  // ---- Tab 1: General Settings (Title, Subtitle, Language, Theme, Register/Verify Policy) ----
  const [general, setGeneral] = useState<PanelGeneralSettings>({ ...DEFAULT_GENERAL, theme: themePref });
  const [savingGeneral, setSavingGeneral] = useState(false);

  // ---- Tab 2: Security Policy / Entrance / Human Verify / Single-Port Network & TLS ----
  const [config, setConfig] = useState<SecurityConfig | null>(null);
  const [tls, setTls] = useState<TLSStatus | null>(null);
  const [entranceEnabled, setEntranceEnabled] = useState(false);
  const [entranceInput, setEntranceInput] = useState('');
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [turnstileSecretInput, setTurnstileSecretInput] = useState('');
  const [clearTurnstileSecret, setClearTurnstileSecret] = useState(false);

  // Single-port listening port + HTTPS hot-toggle state
  const [netPortInput, setNetPortInput] = useState('3000');
  const [netActivePort, setNetActivePort] = useState(3000);
  const [netActiveHttps, setNetActiveHttps] = useState(false);
  const [netHttpsEnabled, setNetHttpsEnabled] = useState(false);
  const [netHttpsRedirect, setNetHttpsRedirect] = useState(true);
  const [netInContainer, setNetInContainer] = useState(false);
  const [managedCerts, setManagedCerts] = useState<PanelNetworkCertOption[]>([]);
  const [certMode, setCertMode] = useState<'keep' | 'managed' | 'upload'>('keep');
  const [selectedSslCertId, setSelectedSslCertId] = useState('');
  const [customCertPem, setCustomCertPem] = useState('');
  const [customKeyPem, setCustomKeyPem] = useState('');
  const [savingNetwork, setSavingNetwork] = useState(false);
  const [networkRedirectUrl, setNetworkRedirectUrl] = useState('');

  // ---- Tab 3: SMTP Email Service ----
  const [smtp, setSmtp] = useState<SmtpConfigItem>({
    enabled: false,
    host: '',
    port: 465,
    secure: true,
    username: '',
    fromAddress: '',
    fromName: 'NetPulse',
  });
  const [smtpConfigured, setSmtpConfigured] = useState(false);
  const [smtpPassword, setSmtpPassword] = useState('');
  const [clearSmtpPassword, setClearSmtpPassword] = useState(false);
  const [smtpTestTo, setSmtpTestTo] = useState('');
  const [savingSmtp, setSavingSmtp] = useState(false);
  const [testingSmtp, setTestingSmtp] = useState(false);

  // ---- Tab 4: OAuth / OIDC (Provider config only; bindings live in UsersView) ----
  const [oauthProviders, setOauthProviders] = useState<OAuthProviderConfigItem[]>([]);
  const [oauthForm, setOauthForm] = useState({
    enabled: false,
    clientId: '',
    clientSecret: '',
    issuerUrl: 'https://auth.wimotek.com',
    redirectUri: '',
    directLogin: false,
    allowNewUserRegistration: false,
    adminEmail: '',
    restrictToBoundOnly: true,
  });
  const [savingOAuth, setSavingOAuth] = useState(false);
  const [linkingOAuth, setLinkingOAuth] = useState(false);

  // ---- Tab 6: Optional Redis Backend ----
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

  const notify = useCallback((text: string, type: 'info' | 'success' | 'error' = 'info') => {
    setFeedback({ type, text });
  }, []);

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(''), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const loadGeneral = useCallback(async () => {
    try {
      const res = await apiRequest<{ settings?: PanelGeneralSettings; smtpConfigured?: boolean }>('/api/system/settings');
      if (res.settings) {
        setGeneral({ ...DEFAULT_GENERAL, ...res.settings });
      }
      if (typeof res.smtpConfigured === 'boolean') {
        setSmtpConfigured(res.smtpConfigured);
      }
    } catch {
      // keep defaults if endpoint unavailable
    }
  }, []);

  const loadPolicyAndTls = useCallback(async () => {
    const [secRes, netRes] = await Promise.all([
      apiRequest<{ security: SecurityConfig; tlsStatus?: TLSStatus }>('/api/security/config'),
      apiRequest<PanelNetworkConfig>('/api/system/network').catch(() => null),
    ]);
    setConfig(secRes.security);
    setTls(netRes?.tlsStatus || secRes.tlsStatus || null);
    setTurnstileSecretInput('');
    setClearTurnstileSecret(false);
    const ent = (secRes.security.securityEntrance || '').trim();
    setEntranceEnabled(ent.length > 0);
    setEntranceInput(ent);
    if (netRes) {
      setNetPortInput(String(netRes.port || 3000));
      setNetActivePort(netRes.port || 3000);
      setNetActiveHttps(Boolean(netRes.httpsEnabled));
      setNetHttpsEnabled(Boolean(netRes.httpsEnabled));
      setNetHttpsRedirect(netRes.httpsRedirect !== false);
      setNetInContainer(Boolean(netRes.inContainer));
      setManagedCerts(netRes.managedCerts || []);
    }
  }, []);

  const loadSmtp = useCallback(async () => {
    try {
      const res = await apiRequest<{ config?: SmtpConfigItem; configured?: boolean }>('/api/system/smtp/config');
      if (res.config) {
        setSmtp({
          enabled: Boolean(res.config.enabled),
          host: res.config.host || '',
          port: res.config.port || 465,
          secure: res.config.secure ?? true,
          username: res.config.username || '',
          fromAddress: res.config.fromAddress || '',
          fromName: res.config.fromName || 'NetPulse',
          hasPassword: res.config.hasPassword,
          passwordPreview: res.config.passwordPreview,
        });
      }
      setSmtpConfigured(Boolean(res.configured));
      setSmtpPassword('');
      setClearSmtpPassword(false);
    } catch {
      // ignore if forbidden or unavailable
    }
  }, []);

  const loadOAuth = useCallback(async () => {
    const res = await apiRequest<{ providers?: OAuthProviderConfigItem[] }>('/api/security/oauth');
    const list = res.providers || [];
    setOauthProviders(list);
    const found = list.find((p) => p.provider === 'wimotek');
    setOauthForm({
      enabled: Boolean(found?.enabled),
      clientId: found?.clientId || '',
      clientSecret: '',
      issuerUrl: found?.issuerUrl || 'https://auth.wimotek.com',
      redirectUri: found?.redirectUri || '',
      directLogin: Boolean(found?.directLogin),
      allowNewUserRegistration: Boolean(found?.allowNewUserRegistration),
      adminEmail: found?.adminEmail || '',
      restrictToBoundOnly: found?.restrictToBoundOnly !== undefined ? Boolean(found.restrictToBoundOnly) : true,
    });
  }, []);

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
    void loadGeneral();
    void loadPolicyAndTls();
    void loadSmtp();
    void loadOAuth().catch(() => {});
    void loadRedis().catch(() => {});
  }, [loadGeneral, loadPolicyAndTls, loadSmtp, loadOAuth, loadRedis]);

  // ---- Handlers: General Settings ----
  const saveGeneralSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingGeneral(true);
    try {
      const res = await apiRequest<{ settings: PanelGeneralSettings }>('/api/system/settings', {
        method: 'PUT',
        body: JSON.stringify(general),
      });
      setGeneral(res.settings);
      onChangeTheme?.(res.settings.theme);
      onSettingsChanged?.();
      notify('基础设置已保存并立即生效', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : '保存基础设置失败', 'error');
    } finally {
      setSavingGeneral(false);
    }
  };

  // ---- Handlers: Security Policy / Entrance / Human Verify / TLS ----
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
      onSettingsChanged?.();
      notify(
        res.security.securityEntrance
          ? `安全策略已保存，安全入口已启用：${window.location.origin}/${res.security.securityEntrance}`
          : '安全策略已保存',
        'success'
      );
      await loadPolicyAndTls();
    } catch (err) {
      notify(err instanceof Error ? err.message : '保存安全配置失败', 'error');
    } finally {
      setSavingPolicy(false);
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

  const savePanelNetwork = async (e: React.FormEvent) => {
    e.preventDefault();
    const parsedPort = Number(netPortInput.trim());
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      notify('面板端口号必须为 1 到 65535 之间的整数', 'error');
      return;
    }
    if (certMode === 'managed' && !selectedSslCertId) {
      notify('请选择一个已签发的证书，或切换回「保持当前 / 自动自签名」', 'error');
      return;
    }
    if (certMode === 'upload' && (!customCertPem.trim() || !customKeyPem.trim())) {
      notify('请完整填写 PEM 证书链 (fullchain.pem) 与私钥 (privkey.pem)', 'error');
      return;
    }
    setSavingNetwork(true);
    setNetworkRedirectUrl('');
    try {
      const payload: Record<string, unknown> = {
        port: parsedPort,
        httpsEnabled: netHttpsEnabled,
        httpsRedirect: netHttpsRedirect,
      };
      if (certMode === 'managed' && selectedSslCertId) {
        payload.sslCertId = selectedSslCertId;
      } else if (certMode === 'upload') {
        payload.certPem = customCertPem.trim();
        payload.keyPem = customKeyPem.trim();
      }
      const res = await apiRequest<{
        ok?: boolean;
        port?: number;
        httpsEnabled?: boolean;
        httpsRedirect?: boolean;
        portChanged?: boolean;
        httpsChanged?: boolean;
        inContainer?: boolean;
        redirectUrl?: string;
        tlsStatus?: TLSStatus;
        message?: string;
      }>('/api/system/network', {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      if (res.tlsStatus) setTls(res.tlsStatus);
      if (typeof res.port === 'number') {
        setNetActivePort(res.port);
        setNetPortInput(String(res.port));
      }
      if (typeof res.httpsEnabled === 'boolean') {
        setNetHttpsEnabled(res.httpsEnabled);
        setNetActiveHttps(res.httpsEnabled);
      }
      if (typeof res.httpsRedirect === 'boolean') setNetHttpsRedirect(res.httpsRedirect);
      if (typeof res.inContainer === 'boolean') setNetInContainer(res.inContainer);
      setCertMode('keep');
      setCustomCertPem('');
      setCustomKeyPem('');
      if ((res.portChanged || res.httpsChanged) && res.redirectUrl) {
        setNetworkRedirectUrl(res.redirectUrl);
        notify(
          `${res.message || '面板端口与 HTTPS 配置已热生效'}。如浏览器未自动跳转，请点击下方新地址访问。`,
          'success'
        );
      } else {
        notify(res.message || '面板端口与 HTTPS 配置已保存并生效', 'success');
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : '保存面板端口与 HTTPS 设置失败', 'error');
    } finally {
      setSavingNetwork(false);
    }
  };

  // ---- Handlers: SMTP ----
  const saveSmtpConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingSmtp(true);
    try {
      const payload: Record<string, unknown> = {
        enabled: smtp.enabled,
        host: smtp.host.trim(),
        port: Number(smtp.port) || 465,
        secure: smtp.secure,
        username: smtp.username.trim(),
        fromAddress: smtp.fromAddress.trim(),
        fromName: smtp.fromName.trim(),
        clearPassword: clearSmtpPassword,
      };
      if (smtpPassword) payload.password = smtpPassword;
      const res = await apiRequest<{ config?: SmtpConfigItem; configured?: boolean }>('/api/system/smtp/config', {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      if (res.config) setSmtp(res.config);
      setSmtpConfigured(Boolean(res.configured));
      setSmtpPassword('');
      setClearSmtpPassword(false);
      onSettingsChanged?.();
      notify('SMTP 邮件服务配置已保存', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : '保存 SMTP 配置失败', 'error');
    } finally {
      setSavingSmtp(false);
    }
  };

  const testSmtpSend = async () => {
    if (!smtpTestTo.trim()) {
      notify('请先填写测试收件人邮箱', 'error');
      return;
    }
    setTestingSmtp(true);
    try {
      const res = await apiRequest<{ message?: string }>('/api/system/smtp/test', {
        method: 'POST',
        body: JSON.stringify({ to: smtpTestTo.trim() }),
      });
      notify(res.message || '测试邮件发送成功', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : '测试邮件发送失败', 'error');
    } finally {
      setTestingSmtp(false);
    }
  };

  // ---- Handlers: OAuth / OIDC ----
  const saveOAuthProvider = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingOAuth(true);
    try {
      const payload: Record<string, unknown> = {
        enabled: oauthForm.enabled,
        clientId: oauthForm.clientId.trim(),
        issuerUrl: oauthForm.issuerUrl.trim(),
        redirectUri: oauthForm.redirectUri.trim(),
        directLogin: oauthForm.directLogin,
        allowNewUserRegistration: oauthForm.allowNewUserRegistration,
        adminEmail: oauthForm.adminEmail.trim(),
        restrictToBoundOnly: oauthForm.restrictToBoundOnly,
      };
      if (oauthForm.clientSecret.trim()) payload.clientSecret = oauthForm.clientSecret.trim();
      await apiRequest('/api/security/oauth/wimotek', {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      notify('已保存 Wimotek OAuth / OIDC 配置', 'success');
      await loadOAuth();
    } catch (err) {
      notify(err instanceof Error ? err.message : '保存 OAuth 配置失败', 'error');
    } finally {
      setSavingOAuth(false);
    }
  };

  const verifyAndLinkOAuthProvider = async () => {
    setLinkingOAuth(true);
    try {
      const res = await apiRequest<{ summary?: string }>('/api/security/oauth/wimotek/link', {
        method: 'POST',
        body: '{}',
      });
      notify(res.summary || 'Wimotek OAuth 已通过校验并启用', 'success');
      await loadOAuth();
    } catch (err) {
      notify(err instanceof Error ? err.message : '校验 OAuth 提供商失败', 'error');
    } finally {
      setLinkingOAuth(false);
    }
  };

  // ---- Handlers: Redis ----
  const testRedisConnection = async () => {
    setTestingRedis(true);
    try {
      const res = await apiRequest<{ status?: RedisLiveStatus }>('/api/system/redis/test', {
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
        `Redis 连通性测试成功${res.status?.latencyMs !== undefined ? `（${res.status.latencyMs}ms）` : ''}`,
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
      if (redisPassword) payload.password = redisPassword;
      const res = await apiRequest<{ warning?: string; config?: RedisConfigItem; status?: RedisLiveStatus }>(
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
      const res = await apiRequest<{ deleted?: number }>('/api/system/redis/flush-cache', {
        method: 'POST',
        body: '{}',
      });
      notify(`已清理前缀缓存，删除 ${res.deleted ?? 0} 个键`, 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : '清空缓存失败', 'error');
    }
  };

  const currentProviderObj = oauthProviders.find((p) => p.provider === 'wimotek');
  const currentCallbackUri =
    currentProviderObj?.callbackUri ||
    currentProviderObj?.callbackUrl ||
    `${window.location.origin}/auth/callback`;

  const currentVerifyMode = config
    ? config.humanVerifyMode || (config.turnstileEnabled ? 'turnstile' : 'captcha')
    : 'captcha';
  const showTurnstileFields = currentVerifyMode === 'turnstile' || currentVerifyMode === 'both';

  const tabs: Array<{ id: SettingsTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: 'general', label: '基础设置', icon: Settings },
    { id: 'security', label: '安全策略', icon: Lock },
    { id: 'smtp', label: smtpConfigured ? 'SMTP 邮件 · 已启用' : 'SMTP 邮件', icon: Mail },
    { id: 'oauth', label: 'OAuth / SSO', icon: Key },
    { id: 'migration', label: '备份与迁移', icon: Archive },
    { id: 'redis', label: 'Redis 后端', icon: Database },
  ];

  return (
    <div className="space-y-5">
      <div className="space-y-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">设置</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            按子卡集中管理基础外观、安全入口与验证策略、SMTP 发信、OAuth 单点登录、配置备份迁移与 Redis 后端
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 p-1 w-fit max-w-full">
          {tabs.map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`h-8 px-3 rounded-md text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap ${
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

      <FloatingNotice
        message={feedback?.text}
        type={feedback?.type || 'info'}
        onClose={() => setFeedback(null)}
      />

      {/* ==================== TAB 1: 基础设置 ==================== */}
      {tab === 'general' && (
        <form onSubmit={saveGeneralSettings} className="space-y-5">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div>
              <h3 className="text-sm font-semibold flex items-center gap-2">
                <Settings className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                站点信息与外观主题
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                自定义控制台标题、副标题、界面语言与默认外观主题（外观主题将同时应用至登录页及 Turnstile 验证组件）
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">站点标题</label>
                <input
                  type="text"
                  value={general.siteTitle}
                  onChange={(e) => setGeneral({ ...general, siteTitle: e.target.value })}
                  placeholder="NetPulse"
                  maxLength={64}
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">站点副标题</label>
                <input
                  type="text"
                  value={general.siteSubtitle}
                  onChange={(e) => setGeneral({ ...general, siteSubtitle: e.target.value })}
                  placeholder="Self-Hosted Cloud & DNS Console"
                  maxLength={128}
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">默认语言</label>
                <select
                  value={general.language}
                  onChange={(e) => setGeneral({ ...general, language: e.target.value as PanelGeneralSettings['language'] })}
                  className="w-full h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="zh-CN">简体中文 (zh-CN)</option>
                  <option value="zh-TW">繁體中文 (zh-TW)</option>
                  <option value="en-US">English (en-US)</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">外观主题</label>
                <select
                  value={general.theme}
                  onChange={(e) => {
                    const nextTheme = e.target.value as ThemePreference;
                    setGeneral({ ...general, theme: nextTheme });
                    onChangeTheme?.(nextTheme);
                  }}
                  className="w-full h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="system">跟随系统 (Auto)</option>
                  <option value="light">浅色模式 (Light)</option>
                  <option value="dark">深色模式 (Dark)</option>
                </select>
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold flex items-center gap-2">
                  <Mail className="w-4 h-4 text-slate-500" />
                  用户注册与邮箱验证策略
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  注册与更换绑定邮箱均默认强制发送 6 位邮箱验证码校验，需先在「SMTP 邮件」子卡完成发信配置。
                </p>
              </div>
              <button
                type="button"
                onClick={() => setTab('smtp')}
                className={`h-7 px-2.5 rounded-md border text-[11px] font-medium inline-flex items-center gap-1.5 ${
                  smtpConfigured
                    ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300'
                    : 'border-amber-200 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/30 text-amber-700 dark:text-amber-300'
                }`}
              >
                {smtpConfigured ? <CheckCircle2 className="w-3.5 h-3.5" /> : <AlertCircle className="w-3.5 h-3.5" />}
                {smtpConfigured ? 'SMTP 已就绪' : '前往配置 SMTP'}
              </button>
            </div>

            <div className="space-y-2.5 text-xs">
              <label className="flex items-center gap-2.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={general.allowSelfRegister}
                  onChange={(e) => setGeneral({ ...general, allowSelfRegister: e.target.checked })}
                  className="w-4 h-4 rounded accent-blue-600"
                />
                <span>允许新用户在登录弹窗自助注册账号（默认赋予只读权限，需管理员审核提权）</span>
              </label>
              <label className="flex items-center gap-2.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={general.requireEmailVerifyOnRegister}
                  onChange={(e) => setGeneral({ ...general, requireEmailVerifyOnRegister: e.target.checked })}
                  className="w-4 h-4 rounded accent-blue-600"
                />
                <span>注册时必须验证邮箱验证码</span>
              </label>
              <label className="flex items-center gap-2.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={general.requireEmailVerifyOnChange}
                  onChange={(e) => setGeneral({ ...general, requireEmailVerifyOnChange: e.target.checked })}
                  className="w-4 h-4 rounded accent-blue-600"
                />
                <span>修改绑定邮箱时必须验证新邮箱验证码</span>
              </label>
            </div>

            <div className="flex justify-end pt-2 border-t border-slate-100 dark:border-slate-800">
              <button
                type="submit"
                disabled={savingGeneral}
                className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-xs font-medium inline-flex items-center gap-1.5"
              >
                <Save className="w-3.5 h-3.5" />
                {savingGeneral ? '保存中...' : '保存基础设置'}
              </button>
            </div>
          </div>
        </form>
      )}

      {/* ==================== TAB 2: 安全策略 ==================== */}
      {tab === 'security' && (
        <div className="space-y-5">
          {config && (
            <form onSubmit={saveSecurityConfig} className="space-y-5">
              {/* Sub-card: Security Entrance */}
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h3 className="text-sm font-semibold flex items-center gap-2">
                      <Lock className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                      安全入口 (Security Entrance)
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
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
                        if (checked && !entranceInput.trim()) generateRandomEntrance();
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

              {/* Sub-card: Login Hardening */}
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
                    {savingPolicy ? '保存中...' : '保存安全策略'}
                  </button>
                </div>
              </div>

              {/* Sub-card: Human Verification Mode (ONLY shows SiteKey / SecretKey when Turnstile is active) */}
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
                <div>
                  <h3 className="text-sm font-semibold flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                    登录人机验证策略
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                    仅在选择 Cloudflare Turnstile 或双重验证时才需填写 Site Key 与 Secret Key；外观主题已统一归至「基础设置」。
                  </p>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
                  {([
                    {
                      id: 'captcha' as const,
                      title: '仅混淆矢量验证码',
                      desc: '零外部依赖，无需配置任何密钥；采用无文本矢量路径、湍流扭曲与干扰曲线。',
                    },
                    {
                      id: 'turnstile' as const,
                      title: '仅 Cloudflare Turnstile（推荐）',
                      desc: '公网部署首选，有效拦截自动化脚本；无需用户输入图形码。',
                    },
                    {
                      id: 'both' as const,
                      title: '双重验证（叠加）',
                      desc: '同时校验混淆验证码与 Turnstile，适合极高安全敏感场景。',
                    },
                  ]).map((opt) => {
                    const active = currentVerifyMode === opt.id;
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

                {showTurnstileFields ? (
                  <>
                    {(!config.turnstileSiteKey?.trim() || (!config.hasTurnstileSecret && !turnstileSecretInput.trim()) || clearTurnstileSecret) && (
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
                              (已保存 {config.turnstileSecretPreview || '****'})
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
                    </div>
                  </>
                ) : (
                  <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-3.5 py-2.5 text-xs text-slate-500 dark:text-slate-400">
                    当前为「仅混淆矢量验证码」模式，无需配置 Cloudflare Turnstile 的 Site Key 或 Secret Key。
                  </div>
                )}

                <div className="flex justify-end pt-1">
                  <button
                    type="submit"
                    disabled={savingPolicy}
                    className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-xs font-medium inline-flex items-center gap-1.5"
                  >
                    <Save className="w-3.5 h-3.5" />
                    {savingPolicy ? '保存中...' : '保存验证策略'}
                  </button>
                </div>
              </div>
            </form>
          )}

          {/* Sub-card: Single-Port Panel Listener & HTTPS Hot Toggle */}
          <form onSubmit={savePanelNetwork} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-100 dark:border-slate-800">
              <div>
                <h3 className="text-sm font-semibold flex items-center gap-1.5">
                  <span>面板端口与 HTTPS（单端口复用）</span>
                  <HelpTip text="HTTP 与 HTTPS 共用同一监听端口，开启 HTTPS 后无需重启即可热生效；若使用反向代理，通常保持关闭由反代终止 TLS。" />
                </h3>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                  HTTP 与 HTTPS 共用同一监听端口，默认关闭 HTTPS 以免首次部署出现自签名告警或与反代冲突；开启后支持免重启热生效。
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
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

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div>
                <label className="flex items-center gap-1 text-slate-500 dark:text-slate-400 mb-1">
                  <span>面板监听端口（1 - 65535）</span>
                  <HelpTip text="宿主机安装或 Host 网络模式下保存后自动热切换新端口；Docker bridge 映射模式修改后需同步修改 compose 端口映射并重建容器。" />
                </label>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={netPortInput}
                    onChange={(e) => setNetPortInput(e.target.value)}
                    className="w-32 h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono shrink-0"
                    placeholder="3000"
                  />
                  {(() => {
                    const rawHost = typeof window !== 'undefined' && window.location.hostname ? window.location.hostname : 'localhost';
                    const formattedHost = rawHost.includes(':') && !rawHost.startsWith('[') ? `[${rawHost}]` : rawHost;
                    const activeUrl = `${netActiveHttps ? 'https' : 'http'}://${formattedHost}:${netActivePort}`;
                    return (
                      <span
                        className="text-[11px] font-mono text-slate-600 dark:text-slate-300 bg-slate-100 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700 rounded px-2 py-1 break-all"
                        title={activeUrl}
                      >
                        当前运行: {activeUrl}
                      </span>
                    );
                  })()}
                </div>
                <p className="text-[11px] text-slate-400 mt-1">
                  宿主机安装或 Host 网络模式保存后自动热切换新端口；修改前请先确认防火墙/安全组已放行新端口。
                </p>
              </div>

              <div className="space-y-2.5">
                <label className="flex items-center gap-2 font-medium cursor-pointer pt-1">
                  <input
                    type="checkbox"
                    checked={netHttpsEnabled}
                    onChange={(e) => setNetHttpsEnabled(e.target.checked)}
                    className="w-4 h-4 rounded accent-blue-600"
                  />
                  <span>启用面板 HTTPS（与 HTTP 共用 :{netPortInput || netActivePort} 端口）</span>
                  <HelpTip align="right" text="开启后将在当前端口同时识别 TLS 与 HTTP 流量；勾选后需点击底部「保存端口与 HTTPS 设置」才会生效。" />
                </label>
                {netHttpsEnabled && (
                  <label className="flex items-center gap-2 text-slate-600 dark:text-slate-300 cursor-pointer pl-6">
                    <input
                      type="checkbox"
                      checked={netHttpsRedirect}
                      onChange={(e) => setNetHttpsRedirect(e.target.checked)}
                      className="w-3.5 h-3.5 rounded accent-blue-600"
                    />
                    <span>收到直接 HTTP 访问时自动 307 跳转至 HTTPS（自动放行反代回源与健康检查）</span>
                  </label>
                )}
              </div>
            </div>

            {netInContainer && Number(netPortInput) !== netActivePort && (
              <div className="rounded-md border border-amber-200 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/30 px-3.5 py-2.5 text-xs text-amber-800 dark:text-amber-300 flex items-start gap-2">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>
                  检测到当前运行在 Docker 容器中：若采用 bridge 端口映射（如 <code className="font-mono">-p 3000:3000</code>），更改端口后还需同步修改 <code className="font-mono">docker-compose.yml</code> 端口映射并重建容器；若使用 <code className="font-mono">network_mode: host</code> 则立即生效。
                </span>
              </div>
            )}

            <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3.5 space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                <div>
                  证书状态：{tls?.hasCert || tls?.enabled ? `已加载（剩余 ${tls?.daysRemaining ?? '-'} 天）` : '未加载（开启 HTTPS 时将自动生成 ECDSA 自签名证书）'}
                  {tls?.subject ? ` · ${tls.subject}` : ''}
                </div>
                <div className="text-slate-400">目录: {tls?.activeDir || tls?.certDir || '/opt/netpulse/certs'}</div>
              </div>

              {netHttpsEnabled && (
                <div className="space-y-3 pt-1 border-t border-slate-200/80 dark:border-slate-800">
                  <div className="flex flex-wrap items-center gap-4">
                    <span className="inline-flex items-center gap-1 text-slate-500 dark:text-slate-400">
                      <span>证书来源：</span>
                      <HelpTip text="可复用「证书管理」中由 ACME 自动续期的域名证书，或手动粘贴 PEM 证书链与私钥；未指定时自动使用自签名证书。" />
                    </span>
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="radio"
                        name="panelCertMode"
                        checked={certMode === 'keep'}
                        onChange={() => setCertMode('keep')}
                        className="accent-blue-600"
                      />
                      <span>使用当前证书 / 自动自签名</span>
                    </label>
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="radio"
                        name="panelCertMode"
                        checked={certMode === 'managed'}
                        onChange={() => setCertMode('managed')}
                        className="accent-blue-600"
                      />
                      <span>复用「证书管理」中已签发证书</span>
                    </label>
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="radio"
                        name="panelCertMode"
                        checked={certMode === 'upload'}
                        onChange={() => setCertMode('upload')}
                        className="accent-blue-600"
                      />
                      <span>手动粘贴 PEM 证书</span>
                    </label>
                  </div>

                  {certMode === 'managed' && (
                    <div>
                      <select
                        value={selectedSslCertId}
                        onChange={(e) => setSelectedSslCertId(e.target.value)}
                        className="w-full sm:w-96 h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                      >
                        <option value="">-- 请选择已签发的 SSL 证书 --</option>
                        {managedCerts.map((c) => (
                          <option key={c.id} value={c.id}>
                            {c.primaryDomain || c.name} ({c.status}{c.daysRemaining !== undefined ? ` · 剩余 ${c.daysRemaining} 天` : ''})
                          </option>
                        ))}
                      </select>
                      {managedCerts.length === 0 && (
                        <p className="text-[11px] text-slate-400 mt-1">
                          暂无可复用的已签发证书，可先前往「网站 → 证书」申请 Let&apos;s Encrypt 证书。
                        </p>
                      )}
                    </div>
                  )}

                  {certMode === 'upload' && (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-[11px] text-slate-500 dark:text-slate-400 mb-1">
                          证书链 PEM (fullchain.pem)
                        </label>
                        <textarea
                          rows={4}
                          value={customCertPem}
                          onChange={(e) => setCustomCertPem(e.target.value)}
                          placeholder="-----BEGIN CERTIFICATE-----"
                          className="w-full p-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-[11px]"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-500 dark:text-slate-400 mb-1">
                          私钥 PEM (privkey.pem)
                        </label>
                        <textarea
                          rows={4}
                          value={customKeyPem}
                          onChange={(e) => setCustomKeyPem(e.target.value)}
                          placeholder="-----BEGIN PRIVATE KEY-----"
                          className="w-full p-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-[11px]"
                        />
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>

            {networkRedirectUrl && (
              <div className="rounded-md border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 px-3.5 py-2.5 text-xs text-emerald-800 dark:text-emerald-200 flex flex-wrap items-center justify-between gap-2">
                <span>
                  新访问地址已就绪：<strong className="font-mono">{networkRedirectUrl}</strong>
                </span>
                <a
                  href={networkRedirectUrl}
                  className="h-7 px-3 rounded bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-medium inline-flex items-center"
                >
                  立即前往新地址
                </a>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <p className="text-[11px] text-slate-400">
                宿主机应急恢复：<code className="font-mono">netpctl reset https</code> 或 <code className="font-mono">netpulse set-port 3000</code> · 密码与用户管理已统一收口至「用户与权限」。
              </p>
              <button
                type="submit"
                disabled={savingNetwork}
                className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-xs font-medium inline-flex items-center gap-1.5"
              >
                <Save className="w-3.5 h-3.5" />
                {savingNetwork ? '应用中...' : '保存端口与 HTTPS 设置'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ==================== TAB 3: SMTP 邮件 ==================== */}
      {tab === 'smtp' && (
        <div className="space-y-5">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              {smtpConfigured ? (
                <CheckCircle2 className="w-5 h-5 text-emerald-500 shrink-0" />
              ) : (
                <AlertCircle className="w-5 h-5 text-amber-500 shrink-0" />
              )}
              <div className="text-xs">
                <div className="font-semibold">
                  {smtpConfigured ? 'SMTP 邮件服务已就绪' : 'SMTP 邮件服务尚未启用或配置不完整'}
                </div>
                <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                  用于用户自助注册邮箱验证、修改绑定邮箱验证码发送及密码安全通知
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => void loadSmtp()}
              className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs inline-flex items-center gap-1.5"
            >
              <RefreshCw className="w-3.5 h-3.5" /> 刷新
            </button>
          </div>

          <form onSubmit={saveSmtpConfig} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-100 dark:border-slate-800">
              <div>
                <h3 className="text-sm font-semibold">系统 SMTP 发信服务器</h3>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                  密码仅在服务端保存并脱敏展示，不会下发至前端浏览器
                </p>
              </div>
              <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={smtp.enabled}
                  onChange={(e) => setSmtp({ ...smtp, enabled: e.target.checked })}
                  className="w-4 h-4 rounded accent-blue-600"
                />
                <span>启用 SMTP 邮件服务</span>
              </label>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 text-xs">
              <div className="sm:col-span-2 lg:col-span-2">
                <label className="block text-slate-500 dark:text-slate-400 mb-1">SMTP 服务器主机 (Host)</label>
                <input
                  type="text"
                  value={smtp.host}
                  onChange={(e) => setSmtp({ ...smtp, host: e.target.value })}
                  placeholder="smtp.qq.com 或 smtp.gmail.com"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">端口 (Port)</label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={smtp.port}
                  onChange={(e) => setSmtp({ ...smtp, port: Number(e.target.value) || 465 })}
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">SMTP 用户名</label>
                <input
                  type="text"
                  value={smtp.username}
                  onChange={(e) => setSmtp({ ...smtp, username: e.target.value })}
                  placeholder="noreply@example.com"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">
                  密码 / 授权码{' '}
                  {smtp.hasPassword && !clearSmtpPassword && (
                    <span className="text-emerald-600 dark:text-emerald-400 font-mono">
                      (已保存 {smtp.passwordPreview || '****'})
                    </span>
                  )}
                </label>
                <input
                  type="password"
                  value={smtpPassword}
                  onChange={(e) => {
                    setSmtpPassword(e.target.value);
                    if (e.target.value) setClearSmtpPassword(false);
                  }}
                  placeholder={smtp.hasPassword ? '留空保持原密码' : '输入 SMTP 密码或授权码'}
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div className="flex items-end gap-4 pb-2">
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={smtp.secure}
                    onChange={(e) => setSmtp({ ...smtp, secure: e.target.checked })}
                    className="w-4 h-4 rounded accent-blue-600"
                  />
                  <span>SSL / TLS (465)</span>
                </label>
                {smtp.hasPassword && (
                  <label className="inline-flex items-center gap-2 cursor-pointer text-amber-600 dark:text-amber-400">
                    <input
                      type="checkbox"
                      checked={clearSmtpPassword}
                      onChange={(e) => setClearSmtpPassword(e.target.checked)}
                      className="w-4 h-4 rounded accent-amber-600"
                    />
                    <span>清除密码</span>
                  </label>
                )}
              </div>
              <div className="sm:col-span-2 lg:col-span-2">
                <label className="block text-slate-500 dark:text-slate-400 mb-1">发件人邮箱 (From Address)</label>
                <input
                  type="email"
                  value={smtp.fromAddress}
                  onChange={(e) => setSmtp({ ...smtp, fromAddress: e.target.value })}
                  placeholder="noreply@example.com（留空则默认使用用户名）"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-slate-400 mb-1">发件人名称</label>
                <input
                  type="text"
                  value={smtp.fromName}
                  onChange={(e) => setSmtp({ ...smtp, fromName: e.target.value })}
                  placeholder="NetPulse"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-slate-100 dark:border-slate-800">
              <div className="flex flex-wrap items-center gap-2 text-xs flex-1 min-w-[260px]">
                <input
                  type="email"
                  value={smtpTestTo}
                  onChange={(e) => setSmtpTestTo(e.target.value)}
                  placeholder="输入测试收件邮箱（保存后点击测试）"
                  className="flex-1 max-w-xs h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
                <button
                  type="button"
                  disabled={testingSmtp}
                  onClick={() => void testSmtpSend()}
                  className="h-9 px-3.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 font-medium inline-flex items-center gap-1.5"
                >
                  <Send className="w-3.5 h-3.5" />
                  {testingSmtp ? '发送中...' : '发送测试邮件'}
                </button>
              </div>
              <button
                type="submit"
                disabled={savingSmtp}
                className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-xs font-medium inline-flex items-center gap-1.5"
              >
                <Save className="w-3.5 h-3.5" />
                {savingSmtp ? '保存中...' : '保存 SMTP 配置'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ==================== TAB 4: OAUTH / SSO (Provider Config Only) ==================== */}
      {tab === 'oauth' && (
        <div className="space-y-4">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-slate-600 dark:text-slate-300">
              此处仅配置 Wimotek OAuth / OIDC 提供商参数；本地账号的 OAuth 绑定与解绑已迁至「用户与权限」页面统一管理。
            </span>
            {onNavigate && (
              <button
                type="button"
                onClick={() => onNavigate('users')}
                className="h-7 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium inline-flex items-center gap-1.5"
              >
                <Users className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
                前往用户列表管理绑定
              </button>
            )}
          </div>

          <form
            onSubmit={saveOAuthProvider}
            className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-100 dark:border-slate-800">
              <div>
                <h3 className="text-sm font-semibold">Wimotek OAuth / OIDC 配置</h3>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                  密钥使用 AES-256-GCM 加密落盘；严格模式仅允许显式绑定过的账号登录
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
                      (已保存 {currentProviderObj.secretPreview || '****'})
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
      )}

      {/* ==================== TAB 5: 备份与迁移 ==================== */}
      {tab === 'migration' && (
        <BackupMigrationPanel onNotify={notify} onNavigate={onNavigate} />
      )}

      {/* ==================== TAB 6: REDIS 后端 ==================== */}
      {tab === 'redis' && (
        <div className="space-y-5">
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
