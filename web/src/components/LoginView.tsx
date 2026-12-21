import React, { useEffect, useState, useCallback } from 'react';
import {
  ShieldCheck,
  Lock,
  RefreshCw,
  Sun,
  Moon,
  Monitor,
  AlertCircle,
  KeyRound,
  ArrowRight,
  Terminal,
} from 'lucide-react';
import { apiRequest, ApiError, setStoredToken, solvePowChallenge } from '../lib/api';
import type { AuthStatus, CaptchaChallenge } from '../types';
import type { ThemePreference } from '../lib/theme';

interface LoginViewProps {
  authStatus: AuthStatus;
  themePref: ThemePreference;
  onChangeTheme: (pref: ThemePreference) => void;
  onLoginSuccess: () => void;
}

export const LoginView: React.FC<LoginViewProps> = ({
  authStatus,
  themePref,
  onChangeTheme,
  onLoginSuccess,
}) => {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [captchaAnswer, setCaptchaAnswer] = useState('');
  const [sliderValue, setSliderValue] = useState(0);
  const [challenge, setChallenge] = useState<CaptchaChallenge | null>(null);
  const [loadingCaptcha, setLoadingCaptcha] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [entranceBlocked, setEntranceBlocked] = useState(
    authStatus.securityEntranceEnabled && !authStatus.entranceUnlocked
  );

  const loadCaptcha = useCallback(async () => {
    setLoadingCaptcha(true);
    setErrorMsg('');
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

  useEffect(() => {
    if (!entranceBlocked) {
      void loadCaptcha();
    }
  }, [entranceBlocked, loadCaptcha]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!challenge) {
      await loadCaptcha();
      return;
    }
    if (!username.trim() || !password) {
      setErrorMsg('请输入管理员用户名与密码');
      return;
    }
    if (!captchaAnswer.trim()) {
      setErrorMsg('请输入图形验证码');
      return;
    }
    setSubmitting(true);
    setErrorMsg('');
    try {
      const minDwell = authStatus.security?.minFormDwellMs ?? 600;
      const elapsed = Date.now() - challenge.issuedAt;
      if (elapsed < minDwell) {
        await new Promise((r) => setTimeout(r, minDwell - elapsed + 50));
      }

      const powNonce = await solvePowChallenge(challenge.powSalt, challenge.powDifficulty);
      const res = await apiRequest<{ ok?: boolean; token?: string }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          username: username.trim(),
          password,
          challengeId: challenge.challengeId,
          captchaAnswer: captchaAnswer.trim(),
          powNonce,
          sliderValue: challenge.requireSlider ? sliderValue : undefined,
          honeypot: '',
        }),
      });
      if (res.token) {
        setStoredToken(res.token);
      }
      onLoginSuccess();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'SECURITY_ENTRANCE_REQUIRED') {
        setEntranceBlocked(true);
      } else {
        const msg = err instanceof Error ? err.message : '登录失败，请检查凭据';
        setErrorMsg(msg);
        await loadCaptcha();
      }
    } finally {
      setSubmitting(false);
    }
  };

  const [oauthRedirecting, setOauthRedirecting] = useState(false);

  const wimotekEnabled = Boolean(
    authStatus.wimotekOAuth?.enabled ||
      (authStatus.oauthProviders || []).some((p) => (p.provider || p.id) === 'wimotek' && p.enabled)
  );

  const handleWimotekLogin = async () => {
    setOauthRedirecting(true);
    setErrorMsg('');
    try {
      const res = await apiRequest<{ url?: string; error?: string }>(
        '/api/auth/oauth/wimotek/url?mode=login&flow=redirect&returnTo=%2F'
      );
      if (res.url) {
        window.location.assign(res.url);
        return;
      }
      setErrorMsg(res.error || '未能获取 Wimotek OAuth 授权地址');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '发起 Wimotek OAuth 登录失败');
    } finally {
      setOauthRedirecting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col">
      <header className="h-14 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-6 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="w-7 h-7 rounded-md bg-blue-600 flex items-center justify-center">
            <svg viewBox="0 0 32 32" className="w-5 h-5" fill="none">
              <path
                d="M7.5 20.5L12 12.5L16.5 19.5L20.5 13.5L24.5 20.5"
                stroke="#FFFFFF"
                strokeWidth="2.5"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              <circle cx="24.5" cy="10.5" r="2.2" fill="#93C5FD" />
            </svg>
          </div>
          <span className="font-semibold text-base tracking-tight">NetPulse</span>
          <span className="text-xs text-slate-400 dark:text-slate-500 font-mono">Control Plane</span>
        </div>

        <div className="inline-flex items-center rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-0.5">
          {([
            { id: 'system', icon: Monitor, label: '跟随系统' },
            { id: 'light', icon: Sun, label: '亮色' },
            { id: 'dark', icon: Moon, label: '暗色' },
          ] as const).map(({ id, icon: Icon, label }) => (
            <button
              key={id}
              type="button"
              onClick={() => onChangeTheme(id)}
              title={label}
              className={`px-2 py-1 rounded text-xs font-medium flex items-center gap-1 transition-colors ${
                themePref === id
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">{label}</span>
            </button>
          ))}
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center p-6">
        {entranceBlocked ? (
          <div className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-7">
            <div className="w-10 h-10 rounded-lg bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900/60 flex items-center justify-center mb-4">
              <Lock className="w-5 h-5 text-amber-600 dark:text-amber-400" />
            </div>
            <h1 className="text-lg font-semibold tracking-tight mb-2">已启用安全入口保护</h1>
            <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed mb-5">
              Enabling security entrance will only allow logging in to the panel through specified security entrance.
              请通过管理员配置的安全入口路径（如 <code className="font-mono text-xs px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800">https://host:port/&lt;entrance&gt;</code>）访问面板。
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
          <div className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-7">
            <div className="mb-6">
              <div className="flex items-center gap-2 text-blue-600 dark:text-blue-400 text-xs font-medium mb-1.5">
                <ShieldCheck className="w-4 h-4" />
                <span>管理员身份验证</span>
              </div>
              <h1 className="text-xl font-semibold tracking-tight">登录 NetPulse 控制面</h1>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                支持防爆破验证码、PoW 计算校验与安全入口防护
              </p>
            </div>

            {errorMsg && (
              <div className="mb-4 rounded-md border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-3.5 py-2.5 text-xs text-red-700 dark:text-red-300 flex items-start gap-2">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{errorMsg}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  用户名
                </label>
                <input
                  type="text"
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                  placeholder="admin"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  密码
                </label>
                <input
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full h-10 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                  placeholder="输入管理员密码"
                />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    安全验证码
                  </label>
                  <button
                    type="button"
                    onClick={() => void loadCaptcha()}
                    disabled={loadingCaptcha}
                    className="text-xs text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                  >
                    <RefreshCw className={`w-3 h-3 ${loadingCaptcha ? 'animate-spin' : ''}`} />
                    刷新
                  </button>
                </div>
                <div className="flex items-center gap-2.5">
                  <input
                    type="text"
                    value={captchaAnswer}
                    onChange={(e) => setCaptchaAnswer(e.target.value.toUpperCase())}
                    className="flex-1 h-11 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm font-mono tracking-widest uppercase focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                    placeholder="验证码"
                    maxLength={8}
                  />
                  <button
                    type="button"
                    onClick={() => void loadCaptcha()}
                    className="h-11 w-[144px] shrink-0 rounded-md overflow-hidden border border-slate-200 dark:border-slate-700 bg-slate-900 flex items-center justify-center"
                    title="点击刷新验证码"
                  >
                    {challenge?.svg ? (
                      <img
                        src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(challenge.svg)}`}
                        alt="验证码"
                        className="w-full h-full object-cover"
                      />
                    ) : (
                      <span className="text-xs text-slate-400">加载中...</span>
                    )}
                  </button>
                </div>
              </div>

              {challenge?.requireSlider && (
                <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3">
                  <div className="flex items-center justify-between text-xs mb-1.5">
                    <span className="text-slate-600 dark:text-slate-400">
                      请将滑块拖至目标位置：<strong className="font-mono text-blue-600 dark:text-blue-400">{challenge.sliderTarget}</strong>
                    </span>
                    <span className="font-mono tabular-nums text-slate-700 dark:text-slate-300">{sliderValue}</span>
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

              <button
                type="submit"
                disabled={submitting}
                className="w-full h-10 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-sm font-medium flex items-center justify-center gap-2 transition-colors"
              >
                {submitting ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin" />
                    正在校验 PoW 并登录...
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
              <div className="mt-5 pt-5 border-t border-slate-200 dark:border-slate-800">
                <button
                  type="button"
                  disabled={oauthRedirecting}
                  onClick={() => void handleWimotekLogin()}
                  className="w-full h-10 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-60 text-xs font-medium flex items-center justify-center gap-2 transition-colors"
                >
                  <KeyRound className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                  <span>{oauthRedirecting ? '正在跳转 Wimotek OAuth...' : '使用 Wimotek OAuth / OIDC 登录'}</span>
                </button>
              </div>
            )}
          </div>
        )}
      </main>
    </div>
  );
};
