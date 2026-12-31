import React, { useEffect, useRef, useState } from 'react';
import {
  X,
  KeyRound,
  Lock,
  Upload,
  FileKey2,
  ClipboardPaste,
  Sparkles,
  CheckCircle2,
  AlertCircle,
  Loader2,
  Eye,
  EyeOff,
  ChevronDown,
  ChevronRight,
  Wand2,
  Copy,
  Check,
  Plug,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type { SshKeyItem, SshProfile, SshTestResult } from '../types';

export interface SshHostModalProps {
  open: boolean;
  editingProfile?: SshProfile | null;
  sshKeys: SshKeyItem[];
  existingGroups?: string[];
  onClose: () => void;
  onSaved: (profile: SshProfile, isNew: boolean) => void | Promise<void>;
  onKeysChanged: () => void | Promise<void>;
}

type KeyInputMode = 'existing' | 'upload' | 'paste';

const MAX_KEY_FILE_BYTES = 64 * 1024;

function parseSshQuickString(raw: string): {
  username?: string;
  host?: string;
  port?: number;
  suggestPrivateKey?: boolean;
} | null {
  const s = raw.trim();
  if (!s) return null;

  let port: number | undefined;
  let username: string | undefined;
  let host: string | undefined;
  const suggestPrivateKey = /\s-i\s+\S+/.test(s);

  const portFlag = s.match(/(?:^|\s)-p\s*(\d{1,5})(?:\s|$)/i);
  if (portFlag) {
    const p = Number(portFlag[1]);
    if (p >= 1 && p <= 65535) port = p;
  }

  // Strip leading "ssh" and known flags like -i <file>, -p <port>, -o <opt>
  const cleaned = s
    .replace(/^ssh\s+/i, '')
    .replace(/-p\s*\d{1,5}/gi, '')
    .replace(/-i\s+\S+/gi, '')
    .replace(/-o\s+\S+/gi, '')
    .replace(/-[46AaCfGgKkMNnqsTtVvXxYy]+\b/g, '')
    .trim();

  const targetToken = cleaned.split(/\s+/).find((tok) => tok && !tok.startsWith('-')) || '';
  if (!targetToken) return null;

  let hostPart = targetToken;
  if (targetToken.includes('@')) {
    const atIdx = targetToken.lastIndexOf('@');
    username = targetToken.slice(0, atIdx).trim();
    hostPart = targetToken.slice(atIdx + 1).trim();
  }

  // IPv6 [addr]:port or host:port
  const bracketMatch = hostPart.match(/^\[([^\]]+)\](?::(\d{1,5}))?$/);
  if (bracketMatch) {
    host = bracketMatch[1];
    if (bracketMatch[2]) {
      const p = Number(bracketMatch[2]);
      if (p >= 1 && p <= 65535) port = p;
    }
  } else {
    const colonCount = (hostPart.match(/:/g) || []).length;
    if (colonCount === 1) {
      const [h, pStr] = hostPart.split(':');
      host = h.trim();
      const p = Number(pStr);
      if (p >= 1 && p <= 65535) port = p;
    } else {
      host = hostPart;
    }
  }

  if (!host) return null;
  return { username, host, port, suggestPrivateKey };
}

function detectPemInfo(content: string): { valid: boolean; label: string; encrypted: boolean; reason?: string } {
  const trimmed = content.trim();
  if (!trimmed) return { valid: false, label: '', encrypted: false, reason: '文件内容为空' };
  if (trimmed.length > MAX_KEY_FILE_BYTES) {
    return { valid: false, label: '', encrypted: false, reason: '文件超过 64 KB 上限' };
  }
  if (trimmed.includes('\u0000')) {
    return { valid: false, label: '', encrypted: false, reason: '检测到非文本二进制文件' };
  }
  if (!trimmed.includes('-----BEGIN ') || !trimmed.includes('PRIVATE KEY-----')) {
    return {
      valid: false,
      label: '',
      encrypted: false,
      reason: '未识别到 PEM / OpenSSH 私钥头（-----BEGIN ... PRIVATE KEY-----）',
    };
  }
  const encrypted = /ENCRYPTED/i.test(trimmed);
  let label = 'PEM 私钥';
  if (trimmed.includes('OPENSSH PRIVATE KEY')) label = 'OpenSSH 私钥';
  else if (trimmed.includes('RSA PRIVATE KEY')) label = 'RSA 私钥';
  else if (trimmed.includes('EC PRIVATE KEY')) label = 'ECDSA 私钥';
  else if (trimmed.includes('PRIVATE KEY')) label = 'PKCS#8 私钥';
  return { valid: true, label, encrypted };
}

function stripKeyFileExtension(filename: string): string {
  return filename.replace(/\.(pem|key|ppk|cer|crt|txt|priv)$/i, '').trim() || filename;
}

export const SshHostModal: React.FC<SshHostModalProps> = ({
  open,
  editingProfile,
  sshKeys,
  existingGroups = [],
  onClose,
  onSaved,
  onKeysChanged,
}) => {
  const isEdit = Boolean(editingProfile);

  const [quickInput, setQuickInput] = useState('');
  const [name, setName] = useState('');
  const [groupName, setGroupName] = useState('');
  const [host, setHost] = useState('');
  const [port, setPort] = useState(22);
  const [username, setUsername] = useState('root');
  const [authType, setAuthType] = useState<'password' | 'privateKey'>('privateKey');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [keyInputMode, setKeyInputMode] = useState<KeyInputMode>('existing');
  const [selectedKeyId, setSelectedKeyId] = useState('');
  const [privateKeyText, setPrivateKeyText] = useState('');
  const [uploadedFileName, setUploadedFileName] = useState('');
  const [uploadedFileSize, setUploadedFileSize] = useState(0);
  const [uploadError, setUploadError] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [saveToVault, setSaveToVault] = useState(true);
  const [vaultKeyName, setVaultKeyName] = useState('');

  // Inline quick key pair generator
  const [showInlineGen, setShowInlineGen] = useState(false);
  const [genName, setGenName] = useState('');
  const [genAlgo, setGenAlgo] = useState<'ed25519' | 'rsa'>('ed25519');
  const [generatingKey, setGeneratingKey] = useState(false);
  const [generatedKey, setGeneratedKey] = useState<SshKeyItem | null>(null);
  const [copiedKeyField, setCopiedKeyField] = useState<string>('');

  // Advanced
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [keepaliveIntervalSec, setKeepaliveIntervalSec] = useState(15);
  const [notes, setNotes] = useState('');

  // Actions state
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<SshTestResult | null>(null);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState('');

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) return;
    setFormError('');
    setTestResult(null);
    setUploadError('');
    setShowInlineGen(false);
    setGeneratedKey(null);
    setQuickInput('');
    setShowPassword(false);

    if (editingProfile) {
      setName(editingProfile.name || '');
      setGroupName(editingProfile.groupName || '');
      setHost(editingProfile.host || '');
      setPort(editingProfile.port || 22);
      setUsername(editingProfile.username || 'root');
      setAuthType(editingProfile.authType === 'privateKey' ? 'privateKey' : 'password');
      setPassword('');
      setPrivateKeyText('');
      setUploadedFileName('');
      setUploadedFileSize(0);
      setPassphrase('');
      setSelectedKeyId(editingProfile.sshKeyId || '');
      setKeyInputMode(
        editingProfile.sshKeyId || sshKeys.length > 0 ? 'existing' : 'upload'
      );
      setSaveToVault(true);
      setVaultKeyName('');
      setKeepaliveIntervalSec(editingProfile.keepaliveIntervalSec || 15);
      setNotes(editingProfile.notes || '');
      setShowAdvanced(Boolean(editingProfile.notes || (editingProfile.keepaliveIntervalSec && editingProfile.keepaliveIntervalSec !== 15)));
    } else {
      setName('');
      setGroupName('');
      setHost('');
      setPort(22);
      setUsername('root');
      setAuthType(sshKeys.length > 0 ? 'privateKey' : 'password');
      setPassword('');
      setPrivateKeyText('');
      setUploadedFileName('');
      setUploadedFileSize(0);
      setPassphrase('');
      setSelectedKeyId(sshKeys[0]?.id || '');
      setKeyInputMode(sshKeys.length > 0 ? 'existing' : 'upload');
      setSaveToVault(true);
      setVaultKeyName('');
      setKeepaliveIntervalSec(15);
      setNotes('');
      setShowAdvanced(false);
    }
  }, [open, editingProfile, sshKeys]);

  if (!open) return null;

  const pemCheck = privateKeyText.trim() ? detectPemInfo(privateKeyText) : null;

  const handleApplyQuickString = (rawVal?: string) => {
    const val = (rawVal ?? quickInput).trim();
    const parsed = parseSshQuickString(val);
    if (!parsed) {
      setFormError('未能识别连接串，请输入如 ssh -p 2222 ubuntu@1.2.3.4 或 root@10.0.0.8:2200');
      return;
    }
    setFormError('');
    if (parsed.host) setHost(parsed.host);
    if (parsed.port) setPort(parsed.port);
    if (parsed.username) setUsername(parsed.username);
    if (parsed.suggestPrivateKey) setAuthType('privateKey');
    if (!name.trim() && parsed.host) {
      setName(parsed.username ? `${parsed.username}@${parsed.host}` : parsed.host);
    }
    setQuickInput('');
  };

  const handleReadKeyFile = (file: File) => {
    setUploadError('');
    if (file.size > MAX_KEY_FILE_BYTES) {
      setUploadError(`文件过大（${(file.size / 1024).toFixed(1)} KB），SSH 私钥文件不应超过 64 KB`);
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      const info = detectPemInfo(content);
      if (!info.valid) {
        setUploadError(info.reason || '无效的 SSH 私钥文件');
        return;
      }
      setPrivateKeyText(content.trim());
      setUploadedFileName(file.name);
      setUploadedFileSize(file.size);
      if (!vaultKeyName.trim()) {
        setVaultKeyName(stripKeyFileExtension(file.name));
      }
      setTestResult(null);
    };
    reader.onerror = () => {
      setUploadError('读取密钥文件失败，请重试');
    };
    reader.readAsText(file);
  };

  const handleInlineGenerateKey = async () => {
    const keyName = genName.trim() || `${name.trim() || host.trim() || 'ops'}-${genAlgo}`;
    setGeneratingKey(true);
    setFormError('');
    try {
      const res = await apiRequest<{ key: SshKeyItem }>('/api/terminal/keys/generate', {
        method: 'POST',
        body: JSON.stringify({
          name: keyName,
          keyType: genAlgo,
          remark: host.trim() ? `用于主机 ${host.trim()}` : '通过添加 SSH 主机生成',
        }),
      });
      await onKeysChanged();
      if (res.key) {
        setSelectedKeyId(res.key.id);
        setKeyInputMode('existing');
        setGeneratedKey(res.key);
        setGenName('');
        setShowInlineGen(false);
      }
    } catch (err) {
      setFormError(err instanceof Error ? err.message : '生成 SSH 密钥对失败');
    } finally {
      setGeneratingKey(false);
    }
  };

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKeyField(label);
      setTimeout(() => setCopiedKeyField(''), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const buildPayload = () => {
    const base: Record<string, unknown> = {
      name: name.trim(),
      groupName: groupName.trim(),
      host: host.trim(),
      port: Number(port) || 22,
      username: username.trim() || 'root',
      authType,
      keepaliveIntervalSec: Math.min(120, Math.max(5, Number(keepaliveIntervalSec) || 15)),
      notes: notes.trim(),
    };

    if (authType === 'password') {
      if (password) base.password = password;
      base.sshKeyId = '';
    } else {
      if (keyInputMode === 'existing') {
        base.sshKeyId = selectedKeyId;
      } else {
        base.sshKeyId = '';
        if (privateKeyText.trim()) {
          base.privateKey = privateKeyText.trim();
          if (passphrase) base.passphrase = passphrase;
          if (saveToVault) {
            base.saveKeyAsName =
              vaultKeyName.trim() ||
              (uploadedFileName ? stripKeyFileExtension(uploadedFileName) : `${name.trim() || host.trim()} 密钥`);
          }
        }
      }
    }
    return base;
  };

  const validateBeforeAction = (forTest: boolean): string | null => {
    if (!forTest && !name.trim()) return '请填写主机名称';
    if (!host.trim()) return '请填写主机 IP 地址或域名';
    if (!username.trim()) return '请填写 SSH 登录用户名';
    if (authType === 'password') {
      if (!password && !isEdit) return '请输入 SSH 登录密码';
    } else {
      if (keyInputMode === 'existing') {
        if (!selectedKeyId && !(isEdit && editingProfile?.hasPrivateKey)) {
          return '请从密钥库选择一个已有密钥，或切换到「上传证书文件」';
        }
      } else {
        if (!privateKeyText.trim() && !(isEdit && editingProfile?.hasPrivateKey)) {
          return keyInputMode === 'upload' ? '请先上传私钥/证书文件' : '请粘贴 PEM / OpenSSH 私钥内容';
        }
        if (privateKeyText.trim() && pemCheck && !pemCheck.valid) {
          return pemCheck.reason || '私钥格式无效';
        }
      }
    }
    return null;
  };

  const handleTestConnection = async () => {
    const errMsg = validateBeforeAction(true);
    if (errMsg) {
      setFormError(errMsg);
      return;
    }
    setFormError('');
    setTesting(true);
    setTestResult(null);
    try {
      const payload: Record<string, unknown> = {
        profileId: editingProfile?.id || '',
        host: host.trim(),
        port: Number(port) || 22,
        username: username.trim() || 'root',
        authType,
      };
      if (authType === 'password') {
        if (password) payload.password = password;
      } else if (keyInputMode === 'existing') {
        payload.sshKeyId = selectedKeyId;
      } else {
        payload.privateKey = privateKeyText.trim();
        payload.passphrase = passphrase;
      }
      const res = await apiRequest<SshTestResult>('/api/terminal/test', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setTestResult(res);
    } catch (err) {
      setTestResult({ ok: false, error: err instanceof Error ? err.message : '连接测试失败' });
    } finally {
      setTesting(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const errMsg = validateBeforeAction(false);
    if (errMsg) {
      setFormError(errMsg);
      return;
    }
    setFormError('');
    setSaving(true);
    try {
      const payload = buildPayload();
      const url = editingProfile
        ? `/api/terminal/profiles/${encodeURIComponent(editingProfile.id)}`
        : '/api/terminal/profiles';
      const method = editingProfile ? 'PUT' : 'POST';
      const res = await apiRequest<{ profile: SshProfile }>(url, {
        method,
        body: JSON.stringify(payload),
      });
      await onKeysChanged();
      await onSaved(res.profile, !editingProfile);
      onClose();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : '保存 SSH 主机失败');
    } finally {
      setSaving(false);
    }
  };

  const groupSuggestions = Array.from(
    new Set(['生产集群', '亚太边缘', '欧洲节点', '测试环境', ...existingGroups.filter(Boolean)])
  );

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 backdrop-blur-[1px] p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="ssh-host-modal-title"
        className="w-full max-w-2xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl flex flex-col max-h-[90vh] overflow-hidden"
      >
        {/* Header */}
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3 shrink-0">
          <div>
            <h3 id="ssh-host-modal-title" className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {isEdit ? `编辑 SSH 主机 · ${editingProfile?.name}` : '添加 SSH 主机'}
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              支持密码认证、上传 .pem / .key 证书文件，或直接复用已保存密钥；保存后自动同步为集群节点
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭弹窗"
            className="p-1.5 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <form id="ssh-host-form" onSubmit={handleSubmit} className="flex-1 overflow-y-auto px-5 py-4 space-y-4">
          {/* Quick-fill bar (Create mode) */}
          {!isEdit && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3 space-y-1.5">
              <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                <span className="inline-flex items-center gap-1 font-medium text-slate-700 dark:text-slate-300">
                  <Wand2 className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
                  智能连接串识别
                </span>
                <span>粘贴后自动拆分用户名、主机与端口</span>
              </div>
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  value={quickInput}
                  onChange={(e) => setQuickInput(e.target.value)}
                  onPaste={(e) => {
                    const pasted = e.clipboardData.getData('text');
                    if (pasted && (pasted.includes('@') || /^ssh\s+/i.test(pasted.trim()))) {
                      e.preventDefault();
                      handleApplyQuickString(pasted);
                    }
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && quickInput.trim()) {
                      e.preventDefault();
                      handleApplyQuickString();
                    }
                  }}
                  placeholder="例如: ssh -i oracle.pem -p 2222 ubuntu@138.2.45.109 或 root@10.0.0.8:2200"
                  className="flex-1 h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-mono focus:outline-none focus:border-blue-500"
                />
                <button
                  type="button"
                  onClick={() => handleApplyQuickString()}
                  disabled={!quickInput.trim()}
                  className="h-8 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-xs font-medium whitespace-nowrap shrink-0 disabled:opacity-40"
                >
                  解析填充
                </button>
              </div>
            </div>
          )}

          {/* Basic Info */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                主机名称 <span className="text-red-500">*</span>
              </span>
              <input
                required
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="如：新加坡网关节点-01"
                className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs focus:outline-none focus:border-blue-500"
              />
            </label>
            <label className="space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">分组（可选）</span>
              <input
                type="text"
                list="ssh-host-group-suggestions"
                value={groupName}
                onChange={(e) => setGroupName(e.target.value)}
                placeholder="如：生产集群、亚太边缘"
                className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs focus:outline-none focus:border-blue-500"
              />
              <datalist id="ssh-host-group-suggestions">
                {groupSuggestions.map((g) => (
                  <option key={g} value={g} />
                ))}
              </datalist>
            </label>
          </div>

          <div className="grid grid-cols-12 gap-3">
            <label className="col-span-12 sm:col-span-6 space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                主机地址 (IP / 域名) <span className="text-red-500">*</span>
              </span>
              <input
                required
                type="text"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="138.2.45.109 或 node.example.com"
                className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono focus:outline-none focus:border-blue-500"
              />
            </label>
            <label className="col-span-4 sm:col-span-2 space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">端口</span>
              <input
                type="number"
                min={1}
                max={65535}
                value={port}
                onChange={(e) => setPort(Number(e.target.value) || 22)}
                className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono tabular-nums focus:outline-none focus:border-blue-500"
              />
            </label>
            <div className="col-span-8 sm:col-span-4 space-y-1">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  用户名 <span className="text-red-500">*</span>
                </span>
                <span className="text-[11px] text-slate-400">
                  {(['root', 'ubuntu', 'admin'] as const).map((u, idx) => (
                    <React.Fragment key={u}>
                      {idx > 0 && ' · '}
                      <button
                        type="button"
                        onClick={() => setUsername(u)}
                        className={`hover:text-blue-600 dark:hover:text-blue-400 ${
                          username === u ? 'text-blue-600 dark:text-blue-400 font-medium' : ''
                        }`}
                      >
                        {u}
                      </button>
                    </React.Fragment>
                  ))}
                </span>
              </div>
              <input
                required
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="root"
                className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono focus:outline-none focus:border-blue-500"
              />
            </div>
          </div>

          {/* Auth Type Selector */}
          <div className="space-y-3 pt-1">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">身份认证方式</span>
              <div className="inline-grid grid-cols-2 p-0.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-100/80 dark:bg-slate-950 text-xs font-medium">
                <button
                  type="button"
                  onClick={() => {
                    setAuthType('password');
                    setTestResult(null);
                  }}
                  className={`h-7 px-3 rounded inline-flex items-center justify-center gap-1.5 whitespace-nowrap transition-colors ${
                    authType === 'password'
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                  }`}
                >
                  <Lock className="w-3.5 h-3.5" />
                  密码认证
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAuthType('privateKey');
                    setTestResult(null);
                  }}
                  className={`h-7 px-3 rounded inline-flex items-center justify-center gap-1.5 whitespace-nowrap transition-colors ${
                    authType === 'privateKey'
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                  }`}
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  密钥 / 证书认证
                </button>
              </div>
            </div>

            {authType === 'password' ? (
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3.5 space-y-2">
                <label className="block space-y-1">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">SSH 登录密码</span>
                  <div className="relative">
                    <input
                      type={showPassword ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      autoComplete="new-password"
                      placeholder={
                        isEdit && editingProfile?.hasPassword
                          ? '已加密保存原密码，留空则保持不变'
                          : '请输入该主机的 SSH 登录密码'
                      }
                      className="w-full h-9 pl-3 pr-9 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono focus:outline-none focus:border-blue-500"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                      aria-label={showPassword ? '隐藏密码' : '显示密码'}
                    >
                      {showPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </label>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  密码将通过 AES-256-GCM 加密落盘，列表接口不会返回明文密码。
                </p>
              </div>
            ) : (
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3.5 space-y-3">
                {/* 3-way Key Source Tabs */}
                <div className="grid grid-cols-3 gap-1.5 border-b border-slate-200 dark:border-slate-800 pb-2.5 text-xs">
                  <button
                    type="button"
                    onClick={() => setKeyInputMode('existing')}
                    className={`h-8 px-2.5 rounded-md border inline-flex items-center justify-center gap-1.5 whitespace-nowrap font-medium transition-colors ${
                      keyInputMode === 'existing'
                        ? 'border-blue-500 bg-blue-50/70 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300'
                        : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:border-slate-300 dark:hover:border-slate-700'
                    }`}
                  >
                    <FileKey2 className="w-3.5 h-3.5 shrink-0" />
                    选择已有证书 ({sshKeys.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setKeyInputMode('upload')}
                    className={`h-8 px-2.5 rounded-md border inline-flex items-center justify-center gap-1.5 whitespace-nowrap font-medium transition-colors ${
                      keyInputMode === 'upload'
                        ? 'border-blue-500 bg-blue-50/70 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300'
                        : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:border-slate-300 dark:hover:border-slate-700'
                    }`}
                  >
                    <Upload className="w-3.5 h-3.5 shrink-0" />
                    上传证书文件
                  </button>
                  <button
                    type="button"
                    onClick={() => setKeyInputMode('paste')}
                    className={`h-8 px-2.5 rounded-md border inline-flex items-center justify-center gap-1.5 whitespace-nowrap font-medium transition-colors ${
                      keyInputMode === 'paste'
                        ? 'border-blue-500 bg-blue-50/70 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300'
                        : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:border-slate-300 dark:hover:border-slate-700'
                    }`}
                  >
                    <ClipboardPaste className="w-3.5 h-3.5 shrink-0" />
                    粘贴私钥内容
                  </button>
                </div>

                {/* Mode 1: Select Existing Key from Vault */}
                {keyInputMode === 'existing' && (
                  <div className="space-y-2.5">
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        从密钥库直接复用已保存的 SSH 密钥或证书
                      </span>
                      <button
                        type="button"
                        onClick={() => setShowInlineGen((v) => !v)}
                        className="text-xs text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1 whitespace-nowrap"
                      >
                        <Sparkles className="w-3.5 h-3.5" />
                        {showInlineGen ? '取消生成' : '一键生成新密钥对'}
                      </button>
                    </div>

                    {showInlineGen && (
                      <div className="rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50/50 dark:bg-blue-950/20 p-3 space-y-2">
                        <div className="grid grid-cols-12 gap-2">
                          <input
                            type="text"
                            value={genName}
                            onChange={(e) => setGenName(e.target.value)}
                            placeholder="新密钥名称，如：新加坡业务集群密钥"
                            className="col-span-7 h-8 px-2.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                          />
                          <select
                            value={genAlgo}
                            onChange={(e) => setGenAlgo(e.target.value as 'ed25519' | 'rsa')}
                            className="col-span-3 h-8 px-2 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                          >
                            <option value="ed25519">ED25519 (推荐)</option>
                            <option value="rsa">RSA 4096</option>
                          </select>
                          <button
                            type="button"
                            disabled={generatingKey}
                            onClick={() => void handleInlineGenerateKey()}
                            className="col-span-2 h-8 px-2 rounded bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center justify-center gap-1 whitespace-nowrap disabled:opacity-50"
                          >
                            {generatingKey ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : '生成'}
                          </button>
                        </div>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400">
                          服务端生成密钥对并加密保存私钥，生成后可一键复制公钥命令写入目标主机。
                        </p>
                      </div>
                    )}

                    {generatedKey && generatedKey.publicKey && (
                      <div className="rounded-md border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/50 dark:bg-emerald-950/20 p-2.5 space-y-1.5 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-emerald-700 dark:text-emerald-300">
                            已生成并自动选中「{generatedKey.name}」
                          </span>
                          <div className="flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() => void copyText(generatedKey.publicKey || '', 'pub')}
                              className="text-[11px] text-emerald-700 dark:text-emerald-300 hover:underline inline-flex items-center gap-1"
                            >
                              {copiedKeyField === 'pub' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                              复制公钥
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                void copyText(
                                  `mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '${generatedKey.publicKey}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys`,
                                  'cmd'
                                )
                              }
                              className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                            >
                              {copiedKeyField === 'cmd' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                              复制授权命令
                            </button>
                          </div>
                        </div>
                        <div className="font-mono text-[11px] text-slate-600 dark:text-slate-300 truncate">
                          {generatedKey.publicKey}
                        </div>
                      </div>
                    )}

                    {sshKeys.length === 0 ? (
                      <div className="rounded-md border border-dashed border-slate-300 dark:border-slate-700 py-5 px-4 text-center space-y-2">
                        <p className="text-xs text-slate-500 dark:text-slate-400">
                          密钥库暂无已保存的 SSH 证书或私钥
                        </p>
                        <div className="flex items-center justify-center gap-2">
                          <button
                            type="button"
                            onClick={() => setKeyInputMode('upload')}
                            className="h-7 px-3 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-50 dark:hover:bg-slate-800"
                          >
                            上传 .pem / .key 文件
                          </button>
                          <button
                            type="button"
                            onClick={() => setShowInlineGen(true)}
                            className="h-7 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium"
                          >
                            一键生成密钥对
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="space-y-1.5 max-h-44 overflow-y-auto pr-0.5">
                        {sshKeys.map((k) => {
                          const active = selectedKeyId === k.id;
                          return (
                            <button
                              key={k.id}
                              type="button"
                              onClick={() => {
                                setSelectedKeyId(k.id);
                                setTestResult(null);
                              }}
                              className={`w-full text-left rounded-md border px-3 py-2 transition-colors flex items-center justify-between gap-3 ${
                                active
                                  ? 'border-blue-500 bg-blue-50/60 dark:bg-blue-950/30'
                                  : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                              }`}
                            >
                              <div className="min-w-0 flex-1">
                                <div className="flex items-center gap-2 text-xs">
                                  <span
                                    className={`w-3.5 h-3.5 rounded-full border flex items-center justify-center shrink-0 ${
                                      active
                                        ? 'border-blue-600 bg-blue-600'
                                        : 'border-slate-300 dark:border-slate-600'
                                    }`}
                                  >
                                    {active && <span className="w-1.5 h-1.5 rounded-full bg-white" />}
                                  </span>
                                  <span className="font-medium text-slate-900 dark:text-slate-100 truncate">
                                    {k.name}
                                  </span>
                                  <span className="text-[11px] font-mono text-slate-500 shrink-0">
                                    {k.keyType}
                                  </span>
                                  {k.hasPassphrase && (
                                    <span className="text-[11px] text-amber-600 dark:text-amber-400 shrink-0">
                                      · 口令保护
                                    </span>
                                  )}
                                </div>
                                <div className="pl-5.5 mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 font-mono truncate">
                                  {k.fingerprint || '已加密存储'} · 已关联 {k.linkedProfileCount ?? 0} 台主机
                                </div>
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    )}

                    {isEdit && editingProfile?.hasPrivateKey && !editingProfile?.sshKeyId && !selectedKeyId && (
                      <p className="text-[11px] text-slate-500 dark:text-slate-400">
                        当前主机使用独立私钥；若不切换上述密钥，保存后将保留原有独立私钥。
                      </p>
                    )}
                  </div>
                )}

                {/* Mode 2: Upload Key / Certificate File */}
                {keyInputMode === 'upload' && (
                  <div className="space-y-3">
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept=".pem,.key,.ppk,.cer,.crt,.txt,id_rsa,id_ed25519,id_ecdsa"
                      onChange={(e) => {
                        const file = e.target.files?.[0];
                        if (file) handleReadKeyFile(file);
                        e.target.value = '';
                      }}
                      className="hidden"
                    />
                    <div
                      role="button"
                      tabIndex={0}
                      onClick={() => fileInputRef.current?.click()}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          fileInputRef.current?.click();
                        }
                      }}
                      onDragOver={(e) => {
                        e.preventDefault();
                        setIsDragging(true);
                      }}
                      onDragLeave={() => setIsDragging(false)}
                      onDrop={(e) => {
                        e.preventDefault();
                        setIsDragging(false);
                        const file = e.dataTransfer.files?.[0];
                        if (file) handleReadKeyFile(file);
                      }}
                      className={`rounded-lg border border-dashed px-4 py-5 text-center cursor-pointer transition-colors ${
                        isDragging
                          ? 'border-blue-500 bg-blue-50/70 dark:bg-blue-950/30'
                          : 'border-slate-300 dark:border-slate-700 hover:border-blue-400 dark:hover:border-blue-600 bg-slate-50/50 dark:bg-slate-950/40'
                      }`}
                    >
                      {uploadedFileName && pemCheck?.valid ? (
                        <div className="flex items-center justify-between gap-3 text-left">
                          <div className="flex items-center gap-2.5 min-w-0">
                            <CheckCircle2 className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                            <div className="min-w-0">
                              <div className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                                {uploadedFileName}
                              </div>
                              <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                                {pemCheck.label} · {(uploadedFileSize / 1024).toFixed(2)} KB
                                {pemCheck.encrypted ? ' · 检测到口令保护' : ''}
                              </div>
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              setPrivateKeyText('');
                              setUploadedFileName('');
                              setUploadedFileSize(0);
                              setUploadError('');
                            }}
                            className="text-xs text-slate-500 hover:text-red-600 whitespace-nowrap shrink-0"
                          >
                            重新选择
                          </button>
                        </div>
                      ) : (
                        <div className="space-y-1.5">
                          <Upload className="w-5 h-5 mx-auto text-slate-400" />
                          <div className="text-xs font-medium text-slate-700 dark:text-slate-200">
                            点击选择或拖拽 SSH 私钥 / 证书文件至此
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">
                            支持 AWS / Oracle / 阿里云 .pem、.key、id_rsa、id_ed25519（最大 64 KB）
                          </div>
                        </div>
                      )}
                    </div>

                    {uploadError && (
                      <div className="text-xs text-red-600 dark:text-red-400 flex items-center gap-1.5">
                        <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                        <span>{uploadError}</span>
                      </div>
                    )}
                  </div>
                )}

                {/* Mode 3: Paste Raw Private Key */}
                {keyInputMode === 'paste' && (
                  <div className="space-y-1.5">
                    <textarea
                      rows={5}
                      value={privateKeyText}
                      onChange={(e) => {
                        setPrivateKeyText(e.target.value);
                        setUploadedFileName('');
                        setTestResult(null);
                      }}
                      placeholder={'-----BEGIN OPENSSH PRIVATE KEY-----\n...\n-----END OPENSSH PRIVATE KEY-----'}
                      className="w-full p-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono leading-relaxed focus:outline-none focus:border-blue-500"
                    />
                    {pemCheck && (
                      <div
                        className={`text-[11px] flex items-center gap-1.5 ${
                          pemCheck.valid
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-red-600 dark:text-red-400'
                        }`}
                      >
                        {pemCheck.valid ? (
                          <>
                            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                            <span>
                              格式校验通过 · {pemCheck.label}
                              {pemCheck.encrypted ? '（需填写私钥口令）' : ''}
                            </span>
                          </>
                        ) : (
                          <>
                            <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                            <span>{pemCheck.reason}</span>
                          </>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {/* Passphrase & Save-to-Vault options for Upload & Paste modes */}
                {keyInputMode !== 'existing' && (
                  <div className="space-y-2.5 pt-1 border-t border-slate-200 dark:border-slate-800">
                    <label className="block space-y-1">
                      <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                        私钥口令 Passphrase（可选）
                        {pemCheck?.encrypted && (
                          <span className="text-amber-600 dark:text-amber-400 ml-1">· 该私钥已加密，需填写</span>
                        )}
                      </span>
                      <input
                        type="password"
                        value={passphrase}
                        onChange={(e) => setPassphrase(e.target.value)}
                        autoComplete="new-password"
                        placeholder="若私钥未设置口令保护请留空"
                        className="w-full h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono focus:outline-none focus:border-blue-500"
                      />
                    </label>

                    <div className="rounded-md bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 p-2.5 space-y-2">
                      <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={saveToVault}
                          onChange={(e) => setSaveToVault(e.target.checked)}
                          className="rounded border-slate-300 dark:border-slate-600"
                        />
                        同步保存到「SSH 密钥库」，方便后续添加主机时直接选用
                      </label>
                      {saveToVault && (
                        <input
                          type="text"
                          value={vaultKeyName}
                          onChange={(e) => setVaultKeyName(e.target.value)}
                          placeholder={
                            uploadedFileName
                              ? `密钥名称（默认：${stripKeyFileExtension(uploadedFileName)}）`
                              : '密钥库显示名称，如：AWS 新加坡业务私钥'
                          }
                          className="w-full h-8 px-2.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs focus:outline-none focus:border-blue-500"
                        />
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Collapsible Advanced Options */}
          <div className="border-t border-slate-200 dark:border-slate-800 pt-2">
            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200 inline-flex items-center gap-1"
            >
              {showAdvanced ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
              高级选项（心跳保活与备注）
            </button>

            {showAdvanced && (
              <div className="grid grid-cols-12 gap-3 mt-2.5">
                <label className="col-span-4 space-y-1">
                  <span className="text-xs text-slate-600 dark:text-slate-400">Keepalive 间隔（秒）</span>
                  <input
                    type="number"
                    min={5}
                    max={120}
                    value={keepaliveIntervalSec}
                    onChange={(e) => setKeepaliveIntervalSec(Number(e.target.value) || 15)}
                    className="w-full h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono tabular-nums"
                  />
                </label>
                <label className="col-span-8 space-y-1">
                  <span className="text-xs text-slate-600 dark:text-slate-400">主机备注</span>
                  <input
                    type="text"
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    placeholder="如：主库备份节点 / 仅限内网跳板访问"
                    className="w-full h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                  />
                </label>
              </div>
            )}
          </div>

          {/* Inline Error or Test Result Banner */}
          {formError && (
            <div className="rounded-md border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 px-3 py-2 text-xs text-red-700 dark:text-red-300 flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{formError}</span>
            </div>
          )}

          {testResult && (
            <div
              className={`rounded-md border px-3 py-2 text-xs flex items-center justify-between gap-2 ${
                testResult.ok
                  ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300'
                  : 'border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 text-red-700 dark:text-red-300'
              }`}
            >
              <div className="flex items-center gap-2 min-w-0">
                {testResult.ok ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                ) : (
                  <AlertCircle className="w-4 h-4 shrink-0" />
                )}
                <span className="truncate">
                  {testResult.ok ? testResult.summary || 'SSH 连通性测试成功' : testResult.error || '连接失败'}
                </span>
              </div>
              {typeof testResult.latencyMs === 'number' && (
                <span className="font-mono tabular-nums text-[11px] shrink-0">{testResult.latencyMs}ms</span>
              )}
            </div>
          )}
        </form>

        {/* Footer */}
        <div className="px-5 py-3.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 flex items-center justify-between gap-3 shrink-0">
          <button
            type="button"
            disabled={testing || saving}
            onClick={() => void handleTestConnection()}
            className="h-8 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            {testing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Plug className="w-3.5 h-3.5" />}
            测试连接
          </button>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="h-8 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap shrink-0"
            >
              取消
            </button>
            <button
              type="submit"
              form="ssh-host-form"
              disabled={saving}
              className="h-8 px-4 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              {saving && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              {isEdit ? '保存修改' : '保存主机'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
