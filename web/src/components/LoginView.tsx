import React, { useEffect, useState, useCallback, useRef } from 'react';
import {
  ShieldCheck,
  Lock,
  RefreshCw,
  AlertCircle,
  CheckCircle2,
  KeyRound,
  ArrowRight,
  ArrowLeft,
  Terminal,
  Mail,
  X,
  Globe,
  Server,
  Activity,
  Copy,
  Check,
  Shield,
  Layers,
  Cpu,
} from 'lucide-react';
import { apiRequest, ApiError, setStoredToken, solvePowChallenge } from '../lib/api';
import type { AuthStatus, CaptchaChallenge } from '../types';
import type { ThemePreference } from '../lib/theme';
import { ThemeMenu } from './ThemeMenu';
import heroInfraImg from '../assets/images/netpulse_hero_infra.jpg';
import edgeGatewayImg from '../assets/images/netpulse_edge_gateway.jpg';

interface LoginViewProps {
  authStatus: AuthStatus;
  themePref: ThemePreference;
  onChangeTheme: (pref: ThemePreference) => void;
  onLoginSuccess: () => void;
}

declare global {
  interface Window {
    turnstile?: {
      render: (
        container: HTMLElement,
        options: {
          sitekey: string;
          theme?: 'auto' | 'light' | 'dark';
          callback?: (token: string) => void;
          'expired-callback'?: () => void;
          'error-callback'?: () => void;
        }
      ) => string;
      reset: (widgetId?: string) => void;
      remove: (widgetId: string) => void;
    };
  }
}

const TURNSTILE_SCRIPT_ID = 'cf-turnstile-api-script';

interface TurnstileWidgetProps {
  siteKey: string;
  theme?: 'auto' | 'light' | 'dark';
  resetNonce: number;
  onToken: (token: string) => void;
}

const TurnstileWidget: React.FC<TurnstileWidgetProps> = ({
  siteKey,
  theme = 'auto',
  resetNonce,
  onToken,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const widgetIdRef = useRef<string | null>(null);
  const onTokenRef = useRef(onToken);
  const [loadError, setLoadError] = useState('');

  useEffect(() => {
    onTokenRef.current = onToken;
  }, [onToken]);

  useEffect(() => {
    if (!siteKey) return;
    let cancelled = false;

    const mountWidget = () => {
      if (cancelled || !containerRef.current || !window.turnstile) return;
      if (widgetIdRef.current) {
        try {
          window.turnstile.remove(widgetIdRef.current);
        } catch {
          // ignore remove errors
        }
        widgetIdRef.current = null;
      }
      try {
        widgetIdRef.current = window.turnstile.render(containerRef.current, {
          sitekey: siteKey,
          theme,
          callback: (token: string) => onTokenRef.current(token),
          'expired-callback': () => onTokenRef.current(''),
          'error-callback': () => {
            onTokenRef.current('');
            setLoadError('Cloudflare Turnstile 验证组件加载异常，请检查 Site Key 或网络连通性');
          },
        });
        setLoadError('');
      } catch {
        setLoadError('Cloudflare Turnstile 初始化失败');
      }
    };

    if (window.turnstile) {
      mountWidget();
    } else {
      let script = document.getElementById(TURNSTILE_SCRIPT_ID) as HTMLScriptElement | null;
      if (!script) {
        script = document.createElement('script');
        script.id = TURNSTILE_SCRIPT_ID;
        script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
        script.async = true;
        script.defer = true;
        document.head.appendChild(script);
      }
      const onLoad = () => mountWidget();
      const onError = () => {
        if (!cancelled) {
          setLoadError('无法加载 Cloudflare Turnstile 脚本（challenges.cloudflare.com）');
        }
      };
      script.addEventListener('load', onLoad);
      script.addEventListener('error', onError);
      return () => {
        cancelled = true;
        script?.removeEventListener('load', onLoad);
        script?.removeEventListener('error', onError);
        if (widgetIdRef.current && window.turnstile) {
          try {
            window.turnstile.remove(widgetIdRef.current);
          } catch {
            // ignore
          }
          widgetIdRef.current = null;
        }
      };
    }

    return () => {
      cancelled = true;
      if (widgetIdRef.current && window.turnstile) {
        try {
          window.turnstile.remove(widgetIdRef.current);
        } catch {
          // ignore
        }
        widgetIdRef.current = null;
      }
    };
  }, [siteKey, theme]);

  useEffect(() => {
    if (resetNonce > 0 && widgetIdRef.current && window.turnstile) {
      try {
        window.turnstile.reset(widgetIdRef.current);
      } catch {
        // ignore
      }
      onTokenRef.current('');
    }
  }, [resetNonce]);

  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
        <span>Cloudflare Turnstile 人机验证</span>
        <span className="font-mono text-[11px] text-slate-400">CF-Turnstile</span>
      </div>
      <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-2 min-h-[72px] flex items-center justify-center">
        <div ref={containerRef} />
      </div>
      {loadError && (
        <p className="text-[11px] text-amber-600 dark:text-amber-400">{loadError}</p>
      )}
    </div>
  );
};

const COMPOSE_SNIPPET = `services:
  netpulse:
    image: ghcr.io/wimotek/netpulse:latest
    container_name: netpulse
    restart: unless-stopped
    ports:
      - "3000:3000"
      - "3443:3443"
    volumes:
      - /opt/netpulse:/opt/netpulse
      - /var/run/docker.sock:/var/run/docker.sock`;

export const LoginView: React.FC<LoginViewProps> = ({
  authStatus,
  themePref,
  onChangeTheme,
  onLoginSuccess,
}) => {
  // Login modal visibility (never auto-pops on landing unless OAuth callback returns error/bind)
  const [loginModalOpen, setLoginModalOpen] = useState(false);
  const [mode, setMode] = useState<'login' | 'register' | 'forgot' | 'reset' | 'oauth_bind'>('login');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [captchaAnswer, setCaptchaAnswer] = useState('');
  const [sliderValue, setSliderValue] = useState(0);
  const [challenge, setChallenge] = useState<CaptchaChallenge | null>(null);
  const [loadingCaptcha, setLoadingCaptcha] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [successMsg, setSuccessMsg] = useState('');
  const [failedAttempts, setFailedAttempts] = useState(0);

  // Copy state for deploy snippet
  const [copiedDeploy, setCopiedDeploy] = useState(false);
  const [heroImgFailed, setHeroImgFailed] = useState(false);
  const [edgeImgFailed, setEdgeImgFailed] = useState(false);

  // Turnstile state
  const [turnstileToken, setTurnstileToken] = useState('');
  const [turnstileResetNonce, setTurnstileResetNonce] = useState(0);

  // Forgot / Reset password state
  const [resetIdentifier, setResetIdentifier] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');

  // Self-registration state (requires email verification code)
  const [regUsername, setRegUsername] = useState('');
  const [regEmail, setRegEmail] = useState('');
  const [regEmailCode, setRegEmailCode] = useState('');
  const [regPassword, setRegPassword] = useState('');
  const [regConfirmPassword, setRegConfirmPassword] = useState('');
  const [sendingRegCode, setSendingRegCode] = useState(false);
  const [regCountdown, setRegCountdown] = useState(0);

  const siteTitle = authStatus.panelSettings?.siteTitle?.trim() || 'NetPulse';
  const siteSubtitle = authStatus.panelSettings?.siteSubtitle?.trim() || 'Self-Hosted Cloud & DNS Console';
  const allowSelfRegister = authStatus.panelSettings?.allowSelfRegister ?? false;
  const requireEmailVerifyOnRegister = authStatus.panelSettings?.requireEmailVerifyOnRegister ?? true;

  const [entranceBlocked, setEntranceBlocked] = useState(
    authStatus.securityEntranceEnabled && !authStatus.entranceUnlocked
  );

  // Determine effective mutually exclusive human verification mode
  const turnstileCfg = authStatus.turnstile;
  const turnstileConfigured = Boolean(turnstileCfg?.enabled && turnstileCfg.siteKey);
  const humanVerifyMode = authStatus.security?.humanVerifyMode
    || (turnstileConfigured ? 'turnstile' : 'captcha');
  const requireCaptchaOnLogin =
    authStatus.security?.requireCaptcha !== undefined
      ? authStatus.security.requireCaptcha
      : humanVerifyMode === 'captcha' || humanVerifyMode === 'both';
  const effectiveFailedAttempts = Math.max(failedAttempts, turnstileCfg?.failedAttempts ?? 0);
  const showTurnstileOnLogin =
    turnstileConfigured &&
    (humanVerifyMode === 'turnstile' || humanVerifyMode === 'both') &&
    (turnstileCfg?.mode !== 'after_failures' || effectiveFailedAttempts > 0);
  const showTurnstileOnForgot =
    turnstileConfigured && (humanVerifyMode === 'turnstile' || humanVerifyMode === 'both');

  const loadCaptcha = useCallback(async () => {
    setLoadingCaptcha(true);
    try {
      const data = await apiRequest<CaptchaChallenge>('/api/auth/captcha');
      setChallenge(data);
      setCaptchaAnswer('');
      setSliderValue(0);
      setEntranceBlocked(false);
    } catch (err) {
      if (err instanceof ApiError && err.code === 'SECURITY_ENTRANCE_REQUIRED') {
        setEntranceBlocked(true);
      } else {
        setErrorMsg(err instanceof Error ? err.message : '加载安全验证码失败');
      }
    } finally {
      setLoadingCaptcha(false);
    }
  }, []);

  // Load captcha only when modal opens and captcha mode is required
  useEffect(() => {
    if (loginModalOpen && !entranceBlocked && mode === 'login' && requireCaptchaOnLogin) {
      void loadCaptcha();
    }
  }, [loginModalOpen, entranceBlocked, mode, requireCaptchaOnLogin, loadCaptcha]);

  // Close modal with Escape and lock background scroll
  useEffect(() => {
    if (!loginModalOpen) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setLoginModalOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [loginModalOpen]);

  useEffect(() => {
    if (regCountdown <= 0) return;
    const t = window.setTimeout(() => setRegCountdown((c) => Math.max(0, c - 1)), 1000);
    return () => window.clearTimeout(t);
  }, [regCountdown]);

  const openLoginModal = (initialMode: 'login' | 'register' | 'forgot' | 'reset' = 'login') => {
    setErrorMsg('');
    setSuccessMsg('');
    setMode(initialMode);
    setLoginModalOpen(true);
  };

  const handleCopyDeploy = async () => {
    try {
      await navigator.clipboard.writeText(COMPOSE_SNIPPET);
      setCopiedDeploy(true);
      window.setTimeout(() => setCopiedDeploy(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSuccessMsg('');
    if (!username.trim() || !password) {
      setErrorMsg('请输入用户名/邮箱与密码');
      return;
    }
    if (requireCaptchaOnLogin) {
      if (!challenge) {
        await loadCaptcha();
        return;
      }
      if (!captchaAnswer.trim()) {
        setErrorMsg('请输入图形验证码');
        return;
      }
    }
    if (showTurnstileOnLogin && !turnstileToken) {
      setErrorMsg('请先完成 Cloudflare Turnstile 人机验证');
      return;
    }
    setSubmitting(true);
    setErrorMsg('');
    try {
      let powNonce = '';
      if (requireCaptchaOnLogin && challenge) {
        const minDwell = authStatus.security?.minFormDwellMs ?? 600;
        const elapsed = Date.now() - challenge.issuedAt;
        if (elapsed < minDwell) {
          await new Promise((r) => setTimeout(r, minDwell - elapsed + 50));
        }
        powNonce = await solvePowChallenge(challenge.powSalt, challenge.powDifficulty);
      }

      const res = await apiRequest<{ ok?: boolean; token?: string }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          username: username.trim(),
          password,
          challengeId: requireCaptchaOnLogin ? challenge?.challengeId : undefined,
          captchaAnswer: requireCaptchaOnLogin ? captchaAnswer.trim() : undefined,
          powNonce: requireCaptchaOnLogin ? powNonce : undefined,
          sliderValue: requireCaptchaOnLogin && challenge?.requireSlider ? sliderValue : undefined,
          turnstileToken: showTurnstileOnLogin ? turnstileToken : undefined,
          honeypot: '',
        }),
      });
      if (res.token) {
        setStoredToken(res.token);
      }
      setLoginModalOpen(false);
      onLoginSuccess();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'SECURITY_ENTRANCE_REQUIRED') {
        setEntranceBlocked(true);
      } else {
        setFailedAttempts((n) => n + 1);
        setTurnstileResetNonce((n) => n + 1);
        const msg = err instanceof Error ? err.message : '登录失败，请检查凭据';
        setErrorMsg(msg);
        if (requireCaptchaOnLogin) {
          await loadCaptcha();
        }
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleRequestReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg('');
    setSuccessMsg('');
    if (!resetIdentifier.trim()) {
      setErrorMsg('请输入要找回密码的用户名或绑定邮箱');
      return;
    }
    if (showTurnstileOnForgot && !turnstileToken) {
      setErrorMsg('请先完成 Cloudflare Turnstile 人机验证');
      return;
    }
    setSubmitting(true);
    try {
      const res = await apiRequest<{
        ok?: boolean;
        message?: string;
        expiresInMinutes?: number;
        resetToken?: string;
      }>('/api/auth/forgot-password', {
        method: 'POST',
        body: JSON.stringify({
          identifier: resetIdentifier.trim(),
          turnstileToken: showTurnstileOnForgot ? turnstileToken : undefined,
        }),
      });
      setTurnstileResetNonce((n) => n + 1);
      if (res.resetToken) {
        setResetToken(res.resetToken);
      }
      setSuccessMsg(
        res.message ||
          `如果账号存在，重置口令已生成（有效期 ${res.expiresInMinutes ?? 30} 分钟），请联系管理员获取或查收通知。`
      );
      setMode('reset');
    } catch (err) {
      setTurnstileResetNonce((n) => n + 1);
      setErrorMsg(err instanceof Error ? err.message : '请求密码重置失败');
    } finally {
      setSubmitting(false);
    }
  };

  const handleConfirmReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg('');
    setSuccessMsg('');
    if (!resetIdentifier.trim() || !resetToken.trim()) {
      setErrorMsg('请输入用户名/邮箱和重置口令');
      return;
    }
    if (newPassword.length < 8) {
      setErrorMsg('新密码长度至少需要 8 位');
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setErrorMsg('两次输入的新密码不一致');
      return;
    }
    setSubmitting(true);
    try {
      const res = await apiRequest<{ ok?: boolean; message?: string }>('/api/auth/reset-password', {
        method: 'POST',
        body: JSON.stringify({
          identifier: resetIdentifier.trim(),
          token: resetToken.trim(),
          newPassword,
        }),
      });
      setUsername(resetIdentifier.trim());
      setPassword('');
      setResetToken('');
      setNewPassword('');
      setConfirmNewPassword('');
      setSuccessMsg(res.message || '密码已重置，旧会话已全部吊销，请使用新密码登录。');
      setMode('login');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '重置口令无效或已过期');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSendRegisterCode = async () => {
    setErrorMsg('');
    setSuccessMsg('');
    if (!regEmail.trim()) {
      setErrorMsg('请先输入注册邮箱地址');
      return;
    }
    setSendingRegCode(true);
    try {
      const res = await apiRequest<{ message?: string }>('/api/auth/email/send-code', {
        method: 'POST',
        body: JSON.stringify({ email: regEmail.trim(), purpose: 'register' }),
      });
      setRegCountdown(60);
      setSuccessMsg(res.message || '验证码已发送至邮箱，10 分钟内有效');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '发送验证码失败，请确认管理员已配置 SMTP');
    } finally {
      setSendingRegCode(false);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg('');
    setSuccessMsg('');
    if (!regUsername.trim() || !regEmail.trim() || !regPassword) {
      setErrorMsg('请完整填写用户名、邮箱与密码');
      return;
    }
    if (requireEmailVerifyOnRegister && !regEmailCode.trim()) {
      setErrorMsg('请先获取并填写 6 位邮箱验证码');
      return;
    }
    if (regPassword.length < 8) {
      setErrorMsg('密码长度至少需要 8 位');
      return;
    }
    if (regPassword !== regConfirmPassword) {
      setErrorMsg('两次输入的密码不一致');
      return;
    }
    setSubmitting(true);
    try {
      const res = await apiRequest<{ message?: string }>('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          username: regUsername.trim(),
          email: regEmail.trim(),
          emailCode: regEmailCode.trim(),
          password: regPassword,
        }),
      });
      setUsername(regUsername.trim());
      setPassword('');
      setRegEmailCode('');
      setRegPassword('');
      setRegConfirmPassword('');
      setSuccessMsg(res.message || '注册成功，请登录控制台');
      setMode('login');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '注册失败，请检查信息');
    } finally {
      setSubmitting(false);
    }
  };

  interface PendingOAuthBind {
    token: string;
    provider: string;
    subject: string;
    email?: string;
    displayName?: string;
    preferredUsername?: string;
    allowNewUserRegistration?: boolean;
  }

  const [oauthRedirecting, setOauthRedirecting] = useState(false);
  const [oauthPopupFallbackUrl, setOauthPopupFallbackUrl] = useState('');
  const [pendingBind, setPendingBind] = useState<PendingOAuthBind | null>(null);
  const [bindTab, setBindTab] = useState<'existing' | 'new'>('existing');
  const [bindUsername, setBindUsername] = useState('');
  const [bindPassword, setBindPassword] = useState('');
  const [bindNewUsername, setBindNewUsername] = useState('');
  const [bindNewEmail, setBindNewEmail] = useState('');
  const [bindNewPassword, setBindNewPassword] = useState('');
  const oauthPopupRef = useRef<Window | null>(null);
  const oauthPollRef = useRef<number | null>(null);

  const isInIframe = (() => {
    try {
      return window.self !== window.top;
    } catch {
      return true;
    }
  })();

  const wimotekEnabled = Boolean(
    authStatus.wimotekOAuth?.enabled ||
      (authStatus.oauthProviders || []).some((p) => (p.provider || p.id) === 'wimotek' && p.enabled)
  );

  const wimotekStartHref = '/api/auth/oauth/wimotek/start?mode=login&flow=redirect&returnTo=%2F';

  const stopOAuthPolling = useCallback(() => {
    if (oauthPollRef.current !== null) {
      window.clearInterval(oauthPollRef.current);
      oauthPollRef.current = null;
    }
  }, []);

  const openPendingBindFlow = useCallback((pb: PendingOAuthBind) => {
    setPendingBind(pb);
    setBindTab('existing');
    setBindUsername('');
    setBindPassword('');
    const suggestedUser =
      (pb.preferredUsername || (pb.email ? pb.email.split('@')[0] : '') || '').replace(/[^a-zA-Z0-9._-]/g, '');
    setBindNewUsername(suggestedUser);
    setBindNewEmail(pb.email || '');
    setBindNewPassword('');
    setErrorMsg('');
    setSuccessMsg('');
    setMode('oauth_bind');
    setLoginModalOpen(true);
  }, []);

  // Reset redirecting state if mobile browser (e.g. Mobile Edge) restores page from bfcache
  useEffect(() => {
    const onPageShow = () => {
      setOauthRedirecting(false);
    };
    window.addEventListener('pageshow', onPageShow);
    return () => window.removeEventListener('pageshow', onPageShow);
  }, []);

  // Handle OAuth redirect callback query params (?oauth_error=... or ?oauth_bind=...)
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const oauthErr = params.get('oauth_error');
    const oauthBindToken = params.get('oauth_bind');
    if (!oauthErr && !oauthBindToken) return;

    params.delete('oauth_error');
    params.delete('oauth_bind');
    params.delete('local');
    const nextSearch = params.toString();
    const cleanUrl = `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ''}${window.location.hash}`;
    window.history.replaceState({}, document.title, cleanUrl);

    if (oauthErr) {
      setMode('login');
      setErrorMsg(oauthErr);
      setSuccessMsg('');
      setLoginModalOpen(true);
      return;
    }

    if (oauthBindToken) {
      setLoginModalOpen(true);
      setMode('login');
      void (async () => {
        try {
          const res = await apiRequest<{ ok?: boolean; pendingBind?: PendingOAuthBind }>(
            `/api/auth/oauth/pending-bind?token=${encodeURIComponent(oauthBindToken)}`
          );
          if (res.pendingBind) {
            openPendingBindFlow(res.pendingBind);
          } else {
            setErrorMsg('首次绑定会话已过期，请重新点击 Wimotek OAuth 登录');
          }
        } catch (err) {
          setErrorMsg(err instanceof Error ? err.message : '首次绑定会话已过期，请重新登录');
        }
      })();
    }
  }, [openPendingBindFlow]);

  // Listen for exact-origin postMessage from OAuth popup window (used in iframe environments)
  useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      if (oauthPopupRef.current && event.source !== oauthPopupRef.current) return;
      const data = event.data as {
        type?: string;
        ok?: boolean;
        token?: string;
        error?: string;
        needsBinding?: boolean;
        bindToken?: string;
        pendingBind?: PendingOAuthBind;
      } | null;
      if (!data || (data.type !== 'NETPULSE_OAUTH_RESULT' && data.type !== 'NETPLUS_OAUTH_RESULT')) {
        return;
      }
      stopOAuthPolling();
      oauthPopupRef.current = null;
      setOauthRedirecting(false);
      setOauthPopupFallbackUrl('');

      if (data.ok) {
        if (data.token) {
          setStoredToken(data.token);
        }
        setLoginModalOpen(false);
        onLoginSuccess();
        return;
      }
      if (data.needsBinding && data.pendingBind) {
        openPendingBindFlow(data.pendingBind);
        return;
      }
      setErrorMsg(data.error || 'Wimotek OAuth 授权未完成，请重试');
    };
    window.addEventListener('message', onMessage);
    return () => {
      window.removeEventListener('message', onMessage);
      stopOAuthPolling();
    };
  }, [onLoginSuccess, openPendingBindFlow, stopOAuthPolling]);

  const handleWimotekPopupLogin = async () => {
    setOauthRedirecting(true);
    setOauthPopupFallbackUrl('');
    setErrorMsg('');
    setSuccessMsg('');
    try {
      const res = await apiRequest<{ url?: string; error?: string }>(
        '/api/auth/oauth/wimotek/url?mode=login&flow=popup&returnTo=%2F'
      );
      if (!res.url) {
        setOauthRedirecting(false);
        setErrorMsg(res.error || '未能获取 Wimotek OAuth 授权地址');
        return;
      }
      const popup = window.open(res.url, 'netpulse_oauth', 'width=560,height=700');
      if (!popup) {
        setOauthRedirecting(false);
        setOauthPopupFallbackUrl(res.url);
        setErrorMsg('浏览器拦截了授权弹窗，请点击下方链接继续打开 Wimotek 登录页。');
        return;
      }
      oauthPopupRef.current = popup;
      stopOAuthPolling();
      oauthPollRef.current = window.setInterval(() => {
        if (!popup.closed) return;
        stopOAuthPolling();
        oauthPopupRef.current = null;
        setOauthRedirecting(false);
        // Re-check auth status in case COOP severed window.opener
        void (async () => {
          try {
            const st = await apiRequest<AuthStatus>('/api/auth/status');
            if (st.authenticated) {
              setLoginModalOpen(false);
              onLoginSuccess();
            }
          } catch {
            // ignore transient check error
          }
        })();
      }, 500);
    } catch (err) {
      setOauthRedirecting(false);
      setErrorMsg(err instanceof Error ? err.message : '发起 Wimotek OAuth 登录失败');
    }
  };

  const handleOAuthCompleteBind = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pendingBind) return;
    setErrorMsg('');
    setSuccessMsg('');
    if (!bindUsername.trim() || !bindPassword) {
      setErrorMsg('请输入要绑定的本地账号用户名和密码');
      return;
    }
    setSubmitting(true);
    try {
      const res = await apiRequest<{ ok?: boolean; token?: string }>('/api/auth/oauth/complete-bind', {
        method: 'POST',
        body: JSON.stringify({
          bindToken: pendingBind.token,
          username: bindUsername.trim(),
          password: bindPassword,
        }),
      });
      if (res.token) {
        setStoredToken(res.token);
      }
      setPendingBind(null);
      setLoginModalOpen(false);
      onLoginSuccess();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '绑定本地账号失败，请检查凭据');
    } finally {
      setSubmitting(false);
    }
  };

  const handleOAuthRegisterNew = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pendingBind) return;
    setErrorMsg('');
    setSuccessMsg('');
    if (!bindNewUsername.trim()) {
      setErrorMsg('请输入新账号用户名');
      return;
    }
    if (bindNewPassword && bindNewPassword.length < 8) {
      setErrorMsg('如设置本地备用密码，长度至少需要 8 位');
      return;
    }
    setSubmitting(true);
    try {
      const res = await apiRequest<{ ok?: boolean; token?: string }>('/api/auth/oauth/register-new', {
        method: 'POST',
        body: JSON.stringify({
          bindToken: pendingBind.token,
          username: bindNewUsername.trim(),
          email: bindNewEmail.trim(),
          password: bindNewPassword,
        }),
      });
      if (res.token) {
        setStoredToken(res.token);
      }
      setPendingBind(null);
      setLoginModalOpen(false);
      onLoginSuccess();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '创建新账号并绑定失败');
    } finally {
      setSubmitting(false);
    }
  };

  const handleOAuthCancelBind = async () => {
    const tok = pendingBind?.token;
    setPendingBind(null);
    setErrorMsg('');
    setSuccessMsg('');
    setMode('login');
    if (tok) {
      try {
        await apiRequest('/api/auth/oauth/cancel-bind', {
          method: 'POST',
          body: JSON.stringify({ bindToken: tok }),
        });
      } catch {
        // ignore cancel cleanup failure
      }
    }
  };

  return (
    <div className="w-full min-h-screen bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col">
      {/* Top Bar Contract: [Wordmark] — [4 clean single-line nav links] — [Primary CTA + Theme icon] */}
      <header className="sticky top-0 z-30 h-16 border-b border-slate-200/80 dark:border-slate-800/80 bg-white/90 dark:bg-slate-950/90 backdrop-blur-md w-full">
        <div className="w-full h-full px-4 sm:px-6 lg:px-12 xl:px-16 2xl:px-24 flex items-center justify-between gap-4 sm:gap-8">
          <a
            href="#top"
            className="flex items-center gap-2.5 text-lg font-bold tracking-tight text-slate-900 dark:text-white whitespace-nowrap shrink-0"
          >
            <span className="w-7 h-7 rounded-md bg-blue-600 flex items-center justify-center shrink-0">
              <svg viewBox="0 0 32 32" className="w-4 h-4" fill="none" aria-hidden="true">
                <path
                  d="M7.5 20.5L12 12.5L16.5 19.5L20.5 13.5L24.5 20.5"
                  stroke="#FFFFFF"
                  strokeWidth="2.6"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
                <circle cx="24.5" cy="10.5" r="2.2" fill="#93C5FD" />
              </svg>
            </span>
            {siteTitle}
          </a>

          <nav className="hidden md:flex items-center gap-8 text-sm font-medium text-slate-600 dark:text-slate-400">
            <a href="#capabilities" className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0">
              核心能力
            </a>
            <a href="#architecture" className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0">
              网络架构
            </a>
            <a href="#security" className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0">
              安全机制
            </a>
            <a href="#deployment" className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0">
              快速部署
            </a>
          </nav>

          <div className="flex items-center gap-2.5 shrink-0">
            <ThemeMenu themePref={themePref} onChangeTheme={onChangeTheme} align="right" />
            <button
              type="button"
              onClick={() => openLoginModal('login')}
              className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-sm font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/40"
            >
              <span>登录控制台</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </header>

      <main id="top" className="flex-1 w-full">
        {/* Hero Split Section */}
        <section className="w-full min-h-[calc(100svh-4rem)] flex flex-col justify-center px-4 sm:px-6 lg:px-12 xl:px-16 2xl:px-24 py-10 sm:py-14 lg:py-16">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 sm:gap-10 lg:gap-12 xl:gap-16 items-stretch">
            <div className="lg:col-span-6 flex flex-col justify-center min-w-0">
              <p className="text-xs font-medium text-blue-600 dark:text-blue-400 mb-4 tracking-wide">
                自托管多云与双栈 DNS 基础设施控制台
              </p>
              <h1
                className="font-bold tracking-tight text-slate-900 dark:text-white leading-[1.12] mb-5"
                style={{ fontSize: 'clamp(2rem, 3.6vw, 3.75rem)', textWrap: 'balance' }}
              >
                在一个控制面调度全球主机、双栈解析与自动化运维
              </h1>
              <p className="text-base text-slate-600 dark:text-slate-400 leading-relaxed max-w-xl mb-8">
                面向运维团队与独立基础设施工程师的 Go 单二进制控制台。集成批量 IPv4/IPv6 DNS 同步、Oracle Cloud 多区域实例自动化、OpenResty 站点与 TLS 生命周期管理。
              </p>

              <div className="flex flex-wrap items-center gap-4 mb-9">
                <button
                  type="button"
                  onClick={() => openLoginModal('login')}
                  className="h-11 px-6 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-sm font-medium inline-flex items-center gap-2 transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/40"
                >
                  <span>进入控制台</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
                <a
                  href="#capabilities"
                  className="h-11 px-4 rounded-md text-sm font-medium text-slate-700 dark:text-slate-300 hover:text-slate-950 dark:hover:text-white inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                >
                  浏览能力矩阵
                </a>
              </div>

              <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs text-slate-500 dark:text-slate-400">
                <span>Go 单二进制</span>
                <span aria-hidden="true">·</span>
                <span>AES-256-GCM 静态加密</span>
                <span aria-hidden="true">·</span>
                <span>RBAC 多角色</span>
                <span aria-hidden="true">·</span>
                <span>零外部遥测</span>
              </div>
            </div>

            <div className="lg:col-span-6 min-w-0">
              <div className="relative h-64 sm:h-80 md:h-96 lg:h-full lg:min-h-[460px] xl:min-h-[520px] w-full rounded-xl overflow-hidden border border-slate-200 dark:border-slate-800 bg-slate-900">
                {!heroImgFailed ? (
                  <img
                    src={heroInfraImg}
                    alt="NetPulse 云端服务器机廊与光纤骨干基础设施"
                    referrerPolicy="no-referrer"
                    onError={() => setHeroImgFailed(true)}
                    className="w-full h-full object-cover"
                  />
                ) : (
                  <div className="w-full h-full bg-gradient-to-br from-slate-900 via-slate-800 to-blue-950 flex flex-col items-center justify-center text-slate-300 gap-3 p-6 text-center">
                    <Server className="w-10 h-10 text-blue-400" />
                    <span className="text-sm font-medium">NetPulse Edge Infrastructure</span>
                  </div>
                )}
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950/80 via-slate-950/20 to-transparent" />
                <div className="absolute bottom-0 inset-x-0 p-6 text-white">
                  <div className="text-xs font-mono text-blue-200 mb-1">Dual-Stack Edge Control</div>
                  <div className="text-sm font-medium leading-snug max-w-md">
                    统一编排本机与远端 SSH 节点、容器堆栈及多区域公网出口策略。
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Full-width Quantitative Metrics Strip */}
          <div className="mt-14 pt-8 border-t border-slate-200 dark:border-slate-800 grid grid-cols-2 lg:grid-cols-4 gap-8">
            <div>
              <div className="text-2xl font-bold tracking-tight tabular-nums text-slate-900 dark:text-white">
                8+
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                主流 DNS 与多云厂商原生对接
              </div>
            </div>
            <div>
              <div className="text-2xl font-bold tracking-tight tabular-nums text-slate-900 dark:text-white">
                IPv4 / IPv6
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                双栈轮询、弹性 IP 切换与自动同步
              </div>
            </div>
            <div>
              <div className="text-2xl font-bold tracking-tight tabular-nums text-slate-900 dark:text-white">
                100%
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                密钥本地 AES-256-GCM 加密存储
              </div>
            </div>
            <div>
              <div className="text-2xl font-bold tracking-tight tabular-nums text-slate-900 dark:text-white">
                0
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                强制云端上报或外部依赖遥测
              </div>
            </div>
          </div>
        </section>

        {/* Core Capabilities Bento Grid */}
        <section
          id="capabilities"
          className="w-full border-t border-slate-200/80 dark:border-slate-800/80 bg-slate-50/70 dark:bg-slate-900/30 py-16 sm:py-20"
        >
          <div className="w-full px-4 sm:px-6 lg:px-12 xl:px-16 2xl:px-24">
            <div className="max-w-3xl mb-10 sm:mb-12">
              <p className="text-xs font-medium text-blue-600 dark:text-blue-400 mb-2">
                核心能力
              </p>
              <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-white" style={{ textWrap: 'balance' }}>
                从域名解析到主机运维的完整闭环
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-400 mt-3 leading-relaxed">
                减少在多个云控制台、SSH 终端和定时脚本之间反复切换的运维摩擦。
              </p>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
              {/* Featured Wide Card */}
              <div className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden flex flex-col">
                <div className="relative h-56 sm:h-64 w-full bg-slate-900 overflow-hidden">
                  {!edgeImgFailed ? (
                    <img
                      src={edgeGatewayImg}
                      alt="模块化边缘网络路由与双栈节点集群"
                      referrerPolicy="no-referrer"
                      onError={() => setEdgeImgFailed(true)}
                      className="w-full h-full object-cover"
                    />
                  ) : (
                    <div className="w-full h-full bg-gradient-to-br from-slate-900 to-blue-950 flex items-center justify-center">
                      <Globe className="w-10 h-10 text-blue-400" />
                    </div>
                  )}
                  <div className="absolute inset-0 bg-gradient-to-t from-slate-950/60 via-transparent to-transparent" />
                </div>
                <div className="p-6 flex-1 flex flex-col justify-between">
                  <div>
                    <div className="text-xs font-mono text-slate-500 dark:text-slate-400 mb-2">
                      01. DNS & Cloud Automation
                    </div>
                    <h3 className="text-lg font-semibold text-slate-900 dark:text-white mb-2">
                      批量双栈 DNS 同步与 Oracle Cloud 自动化
                    </h3>
                    <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                      原生对接 Cloudflare、DNSPod、阿里云与 Route53，支持域名记录快照与过滤策略；结合 OCI API 实现多区域 ARM 实例创建重试、自适应 429 退避、IPv6 批量轮换及 DNS 联动回写。
                    </p>
                  </div>
                </div>
              </div>

              {/* Right Companion Card */}
              <div className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 flex flex-col justify-between">
                <div>
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400 mb-2">
                    02. Host & Container Ops
                  </div>
                  <h3 className="text-lg font-semibold text-slate-900 dark:text-white mb-2">
                    多节点宿主机、容器与 OpenResty 面板
                  </h3>
                  <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed mb-6">
                    统一纳管本机宿主机与远端 SSH 节点，内置 Docker Compose 堆栈管理、文件编辑器、ACME 证书自动签发与热重载，以及支持 Alt+T / Alt+F 快速呼出的悬浮终端与文件窗。
                  </p>
                </div>
                <div className="pt-5 border-t border-slate-100 dark:border-slate-800 space-y-2.5 text-xs text-slate-600 dark:text-slate-400">
                  <div className="flex items-center gap-2.5">
                    <Layers className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0" />
                    <span>OpenResty 反向代理、Stream SNI 分流与自动 HTTPS</span>
                  </div>
                  <div className="flex items-center gap-2.5">
                    <Cpu className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0" />
                    <span>systemd 服务、监听端口、防火墙规则可视化运维</span>
                  </div>
                  <div className="flex items-center gap-2.5">
                    <Activity className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0" />
                    <span>容器状态巡检、镜像仓库与自定义 Compose 模板</span>
                  </div>
                </div>
              </div>

              {/* Bottom 3-Column Clean Editorial Row */}
              <div className="lg:col-span-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
                <div className="text-xs font-mono text-slate-500 dark:text-slate-400 mb-2">
                  03. Observability
                </div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white mb-2">
                  主动拨测与多渠道告警
                </h3>
                <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                  支持 HTTP / TCP / DNS 周期健康检查与 TLS 到期预警，异常与恢复事件可即时推送至邮件、Telegram、飞书、钉钉或 Webhook。
                </p>
              </div>

              <div className="lg:col-span-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
                <div className="text-xs font-mono text-slate-500 dark:text-slate-400 mb-2">
                  04. Programmability
                </div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white mb-2">
                  MCP 与令牌化 API 接入
                </h3>
                <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                  提供按权限范围隔离的 MCP / REST API 令牌，所有调用均记录审计明细与来源 IP，便于安全接入自动化流水线。
                </p>
              </div>

              <div className="lg:col-span-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
                <div className="text-xs font-mono text-slate-500 dark:text-slate-400 mb-2">
                  05. Governance
                </div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white mb-2">
                  RBAC 权限与容量受控审计
                </h3>
                <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                  支持管理员、运维、只读与自定义模块级权限矩阵，审计日志按 NDJSON 落盘并支持体积上限自动轮转清理。
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* Architecture & Security Section */}
        <section id="architecture" className="w-full px-4 sm:px-6 lg:px-12 xl:px-16 2xl:px-24 py-16 sm:py-20">
          <div id="security" className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-14 items-start scroll-mt-24">
            <div className="lg:col-span-5">
              <p className="text-xs font-medium text-blue-600 dark:text-blue-400 mb-2">
                安全与可信架构
              </p>
              <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-white mb-4" style={{ textWrap: 'balance' }}>
                默认按公网暴露标准加固每一层入口
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed mb-6">
                NetPulse 在认证、存储与传输三个层面内置纵深防护，支持按内网离线或公网托管场景灵活切换验证策略。
              </p>
              <button
                type="button"
                onClick={() => openLoginModal('login')}
                className="h-9 px-4 rounded-md border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-900 text-xs font-medium text-slate-800 dark:text-slate-200 inline-flex items-center gap-1.5 transition-colors"
              >
                <Shield className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
                打开安全登录窗口
              </button>
            </div>

            <div className="lg:col-span-7 divide-y divide-slate-200 dark:divide-slate-800 border-y border-slate-200 dark:border-slate-800">
              {[
                {
                  title: '无文本矢量混淆验证码与 Cloudflare Turnstile 二选一',
                  desc: '本地验证码弃用 SVG 明文标签，改为随机扰动矢量路径、湍流位移滤镜、伪字形干扰与同色系曲线叠加；公网环境可一键切换仅使用 Cloudflare Turnstile，减少用户摩擦并阻断自动化识别。',
                },
                {
                  title: '安全入口隐匿与应急恢复命令行',
                  desc: '启用安全入口后，未授权路径无法访问登录表单；若遗忘入口路径或管理员密码，可在宿主机直接通过 netpctl 工具安全重置。',
                },
                {
                  title: 'SHA-256 工作量证明、滑动限流与渐进锁定',
                  desc: '每次登录挑战均绑定一次性随机盐值与过期时间，配合蜜罐字段、最小停留校验与 IP 级渐进式锁定抵御字典爆破。',
                },
                {
                  title: 'AES-256-GCM 凭证加密与企业 SSO',
                  desc: 'DNS Token、Cloud API 私钥、Turnstile Secret 与 SMTP 凭据仅在服务端加密存储，永不下发至前端；支持对接 Wimotek OAuth / OIDC 统一认证。',
                },
              ].map((item) => (
                <div key={item.title} className="py-5 first:pt-5 last:pb-5">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white mb-1.5">
                    {item.title}
                  </h3>
                  <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                    {item.desc}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Deployment Section */}
        <section
          id="deployment"
          className="w-full border-t border-slate-200/80 dark:border-slate-800/80 bg-slate-50/70 dark:bg-slate-900/30 py-16 sm:py-20 scroll-mt-16"
        >
          <div className="w-full px-4 sm:px-6 lg:px-12 xl:px-16 2xl:px-24 grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-14 items-center">
            <div className="lg:col-span-5">
              <p className="text-xs font-medium text-blue-600 dark:text-blue-400 mb-2">
                快速部署
              </p>
              <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-white mb-3" style={{ textWrap: 'balance' }}>
                一条命令启动完整控制面
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed mb-6">
                容器默认以非 root UID/GID 运行，自动初始化持久化加密目录与可选 ECDSA 自签名 HTTPS 证书。
              </p>
              <button
                type="button"
                onClick={() => openLoginModal('login')}
                className="h-10 px-5 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-sm font-medium inline-flex items-center gap-2 transition-colors"
              >
                <span>立即登录控制台</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>

            <div className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-950 text-slate-100 overflow-hidden">
              <div className="h-10 px-4 border-b border-slate-800 flex items-center justify-between text-xs text-slate-400">
                <span className="font-mono">docker-compose.yml</span>
                <button
                  type="button"
                  onClick={() => void handleCopyDeploy()}
                  className="inline-flex items-center gap-1.5 text-xs text-slate-300 hover:text-white transition-colors"
                >
                  {copiedDeploy ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      <span>已复制</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>复制配置</span>
                    </>
                  )}
                </button>
              </div>
              <pre className="p-5 text-xs font-mono leading-relaxed overflow-x-auto text-slate-200">
                <code>{COMPOSE_SNIPPET}</code>
              </pre>
            </div>
          </div>
        </section>
      </main>

      {/* Quiet Footer */}
      <footer className="w-full border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950">
        <div className="w-full px-4 sm:px-6 lg:px-12 xl:px-16 2xl:px-24 py-8 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-500 dark:text-slate-400">
          <div className="flex items-center gap-3">
            <span className="font-semibold text-slate-900 dark:text-slate-100">{siteTitle}</span>
            <span aria-hidden="true">·</span>
            <span>{siteSubtitle}</span>
          </div>
          <div className="flex items-center gap-6">
            <a href="#capabilities" className="hover:text-slate-900 dark:hover:text-white transition-colors">
              核心能力
            </a>
            <a href="#security" className="hover:text-slate-900 dark:hover:text-white transition-colors">
              安全机制
            </a>
            <button
              type="button"
              onClick={() => openLoginModal('login')}
              className="text-blue-600 dark:text-blue-400 hover:underline font-medium"
            >
              登录控制台
            </button>
            <span className="tabular-nums">© 2026 NetPulse</span>
          </div>
        </div>
      </footer>

      {/* ==================== LOGIN MODAL DIALOG ==================== */}
      {loginModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 sm:p-6"
          role="dialog"
          aria-modal="true"
          aria-labelledby="netpulse-login-modal-title"
        >
          <div
            className="fixed inset-0 bg-slate-950/60 backdrop-blur-sm transition-opacity"
            onClick={() => setLoginModalOpen(false)}
          />

          <div className="relative z-10 w-full max-w-[440px] max-h-[90vh] overflow-y-auto rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 sm:p-7 shadow-2xl shadow-slate-950/30">
            <button
              type="button"
              onClick={() => setLoginModalOpen(false)}
              aria-label="关闭登录弹窗"
              className="absolute top-4 right-4 w-8 h-8 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center justify-center transition-colors"
            >
              <X className="w-4 h-4" />
            </button>

            {entranceBlocked ? (
              <div className="pt-1">
                <div className="w-10 h-10 rounded-lg bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900/60 flex items-center justify-center mb-4">
                  <Lock className="w-5 h-5 text-amber-600 dark:text-amber-400" />
                </div>
                <h2 id="netpulse-login-modal-title" className="text-lg font-semibold tracking-tight mb-2">
                  已启用安全入口保护
                </h2>
                <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed mb-5">
                  当前面板已开启安全入口隐匿策略。请通过管理员配置的专属路径（如{' '}
                  <code className="font-mono text-xs px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800">
                    https://host:port/&lt;entrance&gt;
                  </code>
                  ）访问登录窗口。
                </p>
                <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3.5 text-xs font-mono text-slate-700 dark:text-slate-300 space-y-1.5">
                  <div className="flex items-center gap-1.5 text-slate-500 dark:text-slate-400 font-sans font-medium mb-1">
                    <Terminal className="w-3.5 h-3.5" />
                    宿主机应急恢复命令
                  </div>
                  <div>netpctl user-info</div>
                  <div>netpctl reset entrance</div>
                </div>
              </div>
            ) : (
              <div>
                <div className="mb-5 pr-8">
                  <div className="flex items-center gap-2 text-blue-600 dark:text-blue-400 text-xs font-medium mb-1.5">
                    {mode === 'login' ? (
                      <ShieldCheck className="w-4 h-4" />
                    ) : (
                      <Mail className="w-4 h-4" />
                    )}
                    <span>
                      {mode === 'login'
                        ? `${siteTitle} 身份验证`
                        : mode === 'oauth_bind'
                        ? 'Wimotek OAuth 首次登录绑定'
                        : mode === 'register'
                        ? `${siteTitle} 新用户注册`
                        : mode === 'forgot'
                        ? '找回密码 · 第一步'
                        : '重置密码 · 第二步'}
                    </span>
                  </div>
                  <h2 id="netpulse-login-modal-title" className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white">
                    {mode === 'login'
                      ? '登录控制面'
                      : mode === 'oauth_bind'
                      ? '关联本地控制台账号'
                      : mode === 'register'
                      ? '创建控制台账号'
                      : mode === 'forgot'
                      ? '申请密码重置口令'
                      : '验证口令并设置新密码'}
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                    {mode === 'login'
                      ? humanVerifyMode === 'turnstile' && turnstileConfigured
                        ? '当前已启用 Cloudflare Turnstile 人机校验'
                        : humanVerifyMode === 'both' && turnstileConfigured
                        ? '当前已启用混淆矢量验证码 + Turnstile 双重校验'
                        : '当前已启用混淆矢量验证码与 PoW 安全校验'
                      : mode === 'oauth_bind'
                      ? 'Wimotek 身份已验证，请将其绑定到已有本地账号或创建新账号'
                      : mode === 'register'
                      ? requireEmailVerifyOnRegister
                        ? '注册前需完成邮箱验证码验证（由系统 SMTP 发送）'
                        : '填写用户名、邮箱与密码创建只读账号'
                      : mode === 'forgot'
                      ? '输入账号用户名或绑定邮箱，验证后生成一次性重置口令'
                      : '输入一次性重置口令与新密码，完成后将吊销该账号旧会话'}
                  </p>
                </div>

                {errorMsg && (
                  <div className="mb-4 rounded-md border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-3.5 py-2.5 text-xs text-red-700 dark:text-red-300 flex items-start gap-2">
                    <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{errorMsg}</span>
                  </div>
                )}

                {successMsg && (
                  <div className="mb-4 rounded-md border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 px-3.5 py-2.5 text-xs text-emerald-700 dark:text-emerald-300 flex items-start gap-2">
                    <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{successMsg}</span>
                  </div>
                )}

                {mode === 'login' && (
                  <>
                    <form onSubmit={handleSubmit} className="space-y-4">
                      <div>
                        <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                          用户名 / 邮箱
                        </label>
                        <input
                          type="text"
                          autoComplete="username"
                          autoFocus
                          value={username}
                          onChange={(e) => setUsername(e.target.value)}
                          className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                          placeholder="admin 或 user@example.com"
                        />
                      </div>

                      <div>
                        <div className="flex items-center justify-between mb-1.5">
                          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                            密码
                          </label>
                          {authStatus.forgotPasswordEnabled !== false && (
                            <button
                              type="button"
                              onClick={() => {
                                setErrorMsg('');
                                setSuccessMsg('');
                                setResetIdentifier(username.trim());
                                setTurnstileToken('');
                                setMode('forgot');
                              }}
                              className="text-xs text-blue-600 dark:text-blue-400 hover:underline"
                            >
                              忘记密码？
                            </button>
                          )}
                        </div>
                        <input
                          type="password"
                          autoComplete="current-password"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                          placeholder="输入登录密码"
                        />
                      </div>

                      {requireCaptchaOnLogin && (
                        <div>
                          <div className="flex items-center justify-between mb-1.5">
                            <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
                              安全验证码（点击图片可刷新）
                            </label>
                            <button
                              type="button"
                              onClick={() => void loadCaptcha()}
                              disabled={loadingCaptcha}
                              className="text-xs text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                            >
                              <RefreshCw className={`w-3 h-3 ${loadingCaptcha ? 'animate-spin' : ''}`} />
                              换一张
                            </button>
                          </div>
                          <div className="flex items-center gap-2.5">
                            <input
                              type="text"
                              value={captchaAnswer}
                              onChange={(e) => setCaptchaAnswer(e.target.value.toUpperCase())}
                              className="flex-1 h-12 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm font-mono tracking-widest uppercase focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                              placeholder="输入图形字符"
                              maxLength={8}
                            />
                            <button
                              type="button"
                              onClick={() => void loadCaptcha()}
                              className="h-12 w-[162px] shrink-0 rounded-md overflow-hidden border border-slate-200 dark:border-slate-700 bg-slate-900 flex items-center justify-center focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/40"
                              title="点击刷新验证码"
                            >
                              {challenge?.svg ? (
                                <img
                                  src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(challenge.svg)}`}
                                  alt="混淆安全验证码"
                                  className="w-full h-full object-cover select-none"
                                  draggable={false}
                                />
                              ) : (
                                <span className="text-xs text-slate-400">加载中...</span>
                              )}
                            </button>
                          </div>
                        </div>
                      )}

                      {requireCaptchaOnLogin && challenge?.requireSlider && (
                        <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3">
                          <div className="flex items-center justify-between text-xs mb-1.5">
                            <span className="text-slate-600 dark:text-slate-400">
                              请将滑块拖至目标位置：
                              <strong className="font-mono text-blue-600 dark:text-blue-400">
                                {challenge.sliderTarget}
                              </strong>
                            </span>
                            <span className="font-mono tabular-nums text-slate-700 dark:text-slate-300">
                              {sliderValue}
                            </span>
                          </div>
                          <input
                            type="range"
                            min={0}
                            max={100}
                            value={sliderValue}
                            onChange={(e) => setSliderValue(Number(e.target.value))}
                            className="w-full accent-blue-600"
                          />
                        </div>
                      )}

                      {showTurnstileOnLogin && turnstileCfg?.siteKey && (
                        <TurnstileWidget
                          siteKey={turnstileCfg.siteKey}
                          theme={turnstileCfg.theme || 'auto'}
                          resetNonce={turnstileResetNonce}
                          onToken={setTurnstileToken}
                        />
                      )}

                      <button
                        type="submit"
                        disabled={submitting}
                        className="w-full h-10 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-sm font-medium flex items-center justify-center gap-2 transition-colors"
                      >
                        {submitting ? (
                          <>
                            <RefreshCw className="w-4 h-4 animate-spin" />
                            正在校验并登录...
                          </>
                        ) : (
                          <>
                            <span>登录控制面</span>
                            <ArrowRight className="w-4 h-4" />
                          </>
                        )}
                      </button>
                    </form>

                    {wimotekEnabled && (
                      <div className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                        {isInIframe ? (
                          <button
                            type="button"
                            disabled={oauthRedirecting}
                            onClick={() => void handleWimotekPopupLogin()}
                            className="w-full h-10 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-60 text-xs font-medium flex items-center justify-center gap-2 transition-colors touch-manipulation"
                          >
                            {oauthRedirecting ? (
                              <RefreshCw className="w-4 h-4 animate-spin text-blue-600 dark:text-blue-400" />
                            ) : (
                              <KeyRound className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                            )}
                            <span>
                              {oauthRedirecting ? '等待 Wimotek 授权窗口完成...' : '使用 Wimotek OAuth / OIDC 登录'}
                            </span>
                          </button>
                        ) : (
                          <a
                            href={wimotekStartHref}
                            onClick={() => {
                              setErrorMsg('');
                              setSuccessMsg('');
                              setOauthRedirecting(true);
                            }}
                            className="w-full h-10 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium flex items-center justify-center gap-2 transition-colors touch-manipulation"
                          >
                            {oauthRedirecting ? (
                              <RefreshCw className="w-4 h-4 animate-spin text-blue-600 dark:text-blue-400" />
                            ) : (
                              <KeyRound className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                            )}
                            <span>
                              {oauthRedirecting ? '正在跳转 Wimotek OAuth...' : '使用 Wimotek OAuth / OIDC 登录'}
                            </span>
                          </a>
                        )}
                        {oauthPopupFallbackUrl && (
                          <a
                            href={oauthPopupFallbackUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="w-full h-9 rounded-md border border-blue-200 dark:border-blue-800 bg-blue-50 dark:bg-blue-950/30 text-blue-700 dark:text-blue-300 text-xs font-medium flex items-center justify-center gap-1.5 hover:bg-blue-100 dark:hover:bg-blue-950/50 transition-colors"
                          >
                            <span>在新窗口继续打开 Wimotek 授权页</span>
                            <ArrowRight className="w-3.5 h-3.5" />
                          </a>
                        )}
                      </div>
                    )}
                    {allowSelfRegister && (
                      <div className="mt-4 text-center text-xs text-slate-500 dark:text-slate-400">
                        还没有账号？{' '}
                        <button
                          type="button"
                          onClick={() => {
                            setErrorMsg('');
                            setSuccessMsg('');
                            setMode('register');
                          }}
                          className="text-blue-600 dark:text-blue-400 font-medium hover:underline"
                        >
                          注册新账号（需邮箱验证）
                        </button>
                      </div>
                    )}
                  </>
                )}

                {mode === 'register' && (
                  <form onSubmit={handleRegister} className="space-y-3.5">
                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        用户名 *
                      </label>
                      <input
                        type="text"
                        autoComplete="username"
                        value={regUsername}
                        onChange={(e) => setRegUsername(e.target.value)}
                        className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                        placeholder="3-32 位字母、数字或 _.-"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        邮箱地址 *
                      </label>
                      <div className="flex items-center gap-2">
                        <input
                          type="email"
                          autoComplete="email"
                          value={regEmail}
                          onChange={(e) => setRegEmail(e.target.value)}
                          className="flex-1 h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                          placeholder="name@example.com"
                        />
                        {requireEmailVerifyOnRegister && (
                          <button
                            type="button"
                            disabled={sendingRegCode || regCountdown > 0}
                            onClick={() => void handleSendRegisterCode()}
                            className="h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 text-xs font-medium whitespace-nowrap shrink-0"
                          >
                            {sendingRegCode ? '发送中...' : regCountdown > 0 ? `${regCountdown}s 后重发` : '发送验证码'}
                          </button>
                        )}
                      </div>
                    </div>
                    {requireEmailVerifyOnRegister && (
                      <div>
                        <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                          邮箱验证码 *
                        </label>
                        <input
                          type="text"
                          value={regEmailCode}
                          onChange={(e) => setRegEmailCode(e.target.value)}
                          maxLength={6}
                          className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm font-mono tracking-widest focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                          placeholder="输入 6 位邮件验证码"
                        />
                      </div>
                    )}
                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        登录密码（至少 8 位）*
                      </label>
                      <input
                        type="password"
                        autoComplete="new-password"
                        value={regPassword}
                        onChange={(e) => setRegPassword(e.target.value)}
                        className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                        placeholder="设置登录密码"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        确认密码 *
                      </label>
                      <input
                        type="password"
                        autoComplete="new-password"
                        value={regConfirmPassword}
                        onChange={(e) => setRegConfirmPassword(e.target.value)}
                        className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                        placeholder="再次输入登录密码"
                      />
                    </div>

                    <button
                      type="submit"
                      disabled={submitting}
                      className="w-full h-10 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-sm font-medium flex items-center justify-center gap-2 transition-colors"
                    >
                      {submitting ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Mail className="w-4 h-4" />}
                      <span>{submitting ? '正在注册...' : '验证并注册账号'}</span>
                    </button>

                    <div className="pt-1 text-center text-xs">
                      <button
                        type="button"
                        onClick={() => {
                          setErrorMsg('');
                          setSuccessMsg('');
                          setMode('login');
                        }}
                        className="text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 inline-flex items-center gap-1"
                      >
                        <ArrowLeft className="w-3.5 h-3.5" /> 返回登录
                      </button>
                    </div>
                  </form>
                )}

                {mode === 'forgot' && (
                  <form onSubmit={handleRequestReset} className="space-y-4">
                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        用户名或绑定邮箱
                      </label>
                      <input
                        type="text"
                        autoFocus
                        value={resetIdentifier}
                        onChange={(e) => setResetIdentifier(e.target.value)}
                        className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                        placeholder="输入用户名或邮箱地址"
                      />
                    </div>

                    {showTurnstileOnForgot && turnstileCfg?.siteKey && (
                      <TurnstileWidget
                        siteKey={turnstileCfg.siteKey}
                        theme={turnstileCfg.theme || 'auto'}
                        resetNonce={turnstileResetNonce}
                        onToken={setTurnstileToken}
                      />
                    )}

                    <button
                      type="submit"
                      disabled={submitting}
                      className="w-full h-10 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-sm font-medium flex items-center justify-center gap-2 transition-colors"
                    >
                      {submitting ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Mail className="w-4 h-4" />}
                      <span>{submitting ? '正在处理...' : '获取重置口令'}</span>
                    </button>

                    <div className="flex items-center justify-between pt-2 text-xs">
                      <button
                        type="button"
                        onClick={() => {
                          setErrorMsg('');
                          setSuccessMsg('');
                          setMode('login');
                        }}
                        className="text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 inline-flex items-center gap-1"
                      >
                        <ArrowLeft className="w-3.5 h-3.5" /> 返回登录
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setErrorMsg('');
                          setSuccessMsg('');
                          setMode('reset');
                        }}
                        className="text-blue-600 dark:text-blue-400 hover:underline"
                      >
                        已有重置口令？直接重置
                      </button>
                    </div>
                  </form>
                )}

                {mode === 'reset' && (
                  <form onSubmit={handleConfirmReset} className="space-y-4">
                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        用户名或邮箱
                      </label>
                      <input
                        type="text"
                        value={resetIdentifier}
                        onChange={(e) => setResetIdentifier(e.target.value)}
                        className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                        placeholder="输入用户名或邮箱"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        一次性重置口令
                      </label>
                      <input
                        type="text"
                        value={resetToken}
                        onChange={(e) => setResetToken(e.target.value)}
                        className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                        placeholder="输入重置口令 / Token"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        新密码（至少 8 位）
                      </label>
                      <input
                        type="password"
                        autoComplete="new-password"
                        value={newPassword}
                        onChange={(e) => setNewPassword(e.target.value)}
                        className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                        placeholder="设置新密码"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        确认新密码
                      </label>
                      <input
                        type="password"
                        autoComplete="new-password"
                        value={confirmNewPassword}
                        onChange={(e) => setConfirmNewPassword(e.target.value)}
                        className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                        placeholder="再次输入新密码"
                      />
                    </div>

                    <button
                      type="submit"
                      disabled={submitting}
                      className="w-full h-10 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-sm font-medium flex items-center justify-center gap-2 transition-colors"
                    >
                      {submitting ? <RefreshCw className="w-4 h-4 animate-spin" /> : <KeyRound className="w-4 h-4" />}
                      <span>{submitting ? '正在重置...' : '确认重置密码'}</span>
                    </button>

                    <div className="flex items-center justify-between pt-2 text-xs">
                      <button
                        type="button"
                        onClick={() => {
                          setErrorMsg('');
                          setMode('forgot');
                        }}
                        className="text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 inline-flex items-center gap-1"
                      >
                        <ArrowLeft className="w-3.5 h-3.5" /> 重新获取口令
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setErrorMsg('');
                          setSuccessMsg('');
                          setMode('login');
                        }}
                        className="text-blue-600 dark:text-blue-400 hover:underline"
                      >
                        返回登录
                      </button>
                    </div>
                  </form>
                )}

                {mode === 'oauth_bind' && pendingBind && (
                  <div className="space-y-4">
                    <div className="rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50/70 dark:bg-blue-950/30 p-3 text-xs space-y-1">
                      <div className="font-medium text-blue-900 dark:text-blue-200">
                        已通过 Wimotek OAuth 验证
                      </div>
                      <div className="text-slate-600 dark:text-slate-300 font-mono break-all">
                        {pendingBind.displayName || pendingBind.preferredUsername || pendingBind.email || pendingBind.subject}
                        {pendingBind.email && pendingBind.displayName ? ` (${pendingBind.email})` : ''}
                      </div>
                    </div>

                    {pendingBind.allowNewUserRegistration && (
                      <div className="grid grid-cols-2 gap-1.5 p-1 rounded-md bg-slate-100 dark:bg-slate-800/80 text-xs">
                        <button
                          type="button"
                          onClick={() => {
                            setErrorMsg('');
                            setBindTab('existing');
                          }}
                          className={`h-8 rounded font-medium transition-colors ${
                            bindTab === 'existing'
                              ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
                              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                          }`}
                        >
                          绑定已有账号
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setErrorMsg('');
                            setBindTab('new');
                          }}
                          className={`h-8 rounded font-medium transition-colors ${
                            bindTab === 'new'
                              ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
                              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                          }`}
                        >
                          创建新账号
                        </button>
                      </div>
                    )}

                    {bindTab === 'existing' ? (
                      <form onSubmit={handleOAuthCompleteBind} className="space-y-3.5">
                        <div>
                          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                            本地控制台用户名 / 邮箱
                          </label>
                          <input
                            type="text"
                            autoComplete="username"
                            value={bindUsername}
                            onChange={(e) => setBindUsername(e.target.value)}
                            className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                            placeholder="admin 或本地用户名"
                          />
                        </div>
                        <div>
                          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                            本地登录密码
                          </label>
                          <input
                            type="password"
                            autoComplete="current-password"
                            value={bindPassword}
                            onChange={(e) => setBindPassword(e.target.value)}
                            className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                            placeholder="验证密码后完成绑定并登录"
                          />
                        </div>
                        <button
                          type="submit"
                          disabled={submitting}
                          className="w-full h-10 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-sm font-medium flex items-center justify-center gap-2 transition-colors"
                        >
                          {submitting ? <RefreshCw className="w-4 h-4 animate-spin" /> : <KeyRound className="w-4 h-4" />}
                          <span>{submitting ? '正在绑定...' : '验证并绑定账号'}</span>
                        </button>
                      </form>
                    ) : (
                      <form onSubmit={handleOAuthRegisterNew} className="space-y-3.5">
                        <div>
                          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                            新用户名 *
                          </label>
                          <input
                            type="text"
                            autoComplete="username"
                            value={bindNewUsername}
                            onChange={(e) => setBindNewUsername(e.target.value)}
                            className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                            placeholder="2-48 位字母、数字或 _.-"
                          />
                        </div>
                        <div>
                          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                            邮箱地址
                          </label>
                          <input
                            type="email"
                            autoComplete="email"
                            value={bindNewEmail}
                            onChange={(e) => setBindNewEmail(e.target.value)}
                            className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                            placeholder="name@example.com"
                          />
                        </div>
                        <div>
                          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                            本地备用密码（可选，留空仅用 OAuth 登录）
                          </label>
                          <input
                            type="password"
                            autoComplete="new-password"
                            value={bindNewPassword}
                            onChange={(e) => setBindNewPassword(e.target.value)}
                            className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                            placeholder="如需本地密码请至少输入 8 位"
                          />
                        </div>
                        <button
                          type="submit"
                          disabled={submitting}
                          className="w-full h-10 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-sm font-medium flex items-center justify-center gap-2 transition-colors"
                        >
                          {submitting ? <RefreshCw className="w-4 h-4 animate-spin" /> : <ArrowRight className="w-4 h-4" />}
                          <span>{submitting ? '正在创建...' : '创建账号并登录'}</span>
                        </button>
                      </form>
                    )}

                    <div className="pt-1 text-center">
                      <button
                        type="button"
                        onClick={() => void handleOAuthCancelBind()}
                        className="text-xs text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 hover:underline"
                      >
                        取消绑定并返回登录
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
