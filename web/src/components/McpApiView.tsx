import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Cpu,
  Plus,
  Copy,
  Check,
  Trash2,
  RefreshCw,
  Terminal,
  Sparkles,
  Shield,
  BookOpen,
  Play,
  X,
  Lock,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import { allowedMcpScopesForAuth, roleLabel } from '../lib/permissions';
import type { AuthStatus, McpAccessLogItem, McpTokenItem } from '../types';

interface McpApiViewProps {
  authStatus: AuthStatus | null;
}

type McpTab = 'tokens' | 'prompts' | 'api' | 'playground' | 'logs';

interface PromptTemplate {
  id: string;
  label: string;
  client: string;
  desc: string;
  buildPrompt: (ctx: { endpoint: string; username: string; role: string; scopes: string[]; tokenSample: string; tools: string[] }) => string;
}

const SCOPE_META: Record<string, string> = {
  read: '只读查询 (总览/资产/监控)',
  ops: '运维操作 (容器/网站/定时任务)',
  dns: 'DNS 同步与记录管理',
  database: '数据库实例查询',
  backup: '系统备份触发',
  events: '事件与告警上报',
};

const PROMPT_TEMPLATES: PromptTemplate[] = [
  {
    id: 'general-ops',
    label: '通用 AI 运维助手',
    client: 'System Prompt',
    desc: '适合任意支持 MCP 或 HTTP API 的 AI 对话客户端，自带最小权限约束与安全确认规范。',
    buildPrompt: ({ endpoint, username, role, scopes, tools }) => `你是 NetPulse 基础设施运维助手，当前通过专属隔离账号「${username}（${role}）」访问 MCP 网关。

【连接信息】
- MCP Streamable HTTP Endpoint: ${endpoint}
- 认证方式: Authorization: Bearer <YOUR_PERSONAL_MCP_TOKEN>
- 当前账号被严格授权的作用域 (Scopes): ${scopes.join(', ')}
- 可用 MCP 工具 (${tools.length}): ${tools.join(', ')}

【安全与权限边界规则】
1. 只能调用上述已授权作用域内的工具；如果用户请求超出「${scopes.join(', ')}」的操作，请明确提示无权执行并建议联系管理员调整 RBAC 权限。
2. 禁止在任何回复中回显、记录或猜测 API Token / 密钥明文。
3. 在执行任何有状态变更的操作（如 stop/restart 容器、trigger_dns_sync、save_website、run_cron_job、create_backup）前，必须先调用只读工具核对目标状态，并向用户二次确认影响范围。
4. 遇到 401/403 或权限拒绝时，立即停止重试并展示服务器返回的具体原因。
5. 输出结果请优先采用简洁表格或要点列表，明确给出目标节点、容器/域名名称、当前状态与建议下一步。`,
  },
  {
    id: 'claude-desktop',
    label: 'Claude Desktop / MCP JSON',
    client: 'claude_desktop_config.json',
    desc: '直接复制到 Claude Desktop 或任何标准 mcpServers 客户端配置文件中使用。',
    buildPrompt: ({ endpoint, username, scopes, tokenSample }) => `{
  "mcpServers": {
    "netpulse-${username}": {
      "url": "${endpoint}",
      "headers": {
        "Authorization": "Bearer ${tokenSample}"
      },
      "metadata": {
        "user": "${username}",
        "scopes": ${JSON.stringify(scopes)}
      }
    }
  }
}`,
  },
  {
    id: 'cursor',
    label: 'Cursor / Windsurf Rules',
    client: '.cursorrules / .windsurfrules',
    desc: '粘贴到项目规则中，让 AI 编程助手在排查部署问题时安全调用 NetPulse。',
    buildPrompt: ({ endpoint, username, scopes }) => `# NetPulse MCP 运维协作规则（账号: ${username}）
- 当需要查询运行状态、容器日志、DNS 解析或部署网站时，优先通过 MCP endpoint (${endpoint}) 调用 NetPulse 工具。
- 当前令牌严格隔离于用户「${username}」，仅拥有作用域：${scopes.join(', ')}。
- 严禁将 MCP Token 写入代码仓库、.env 提交文件或日志输出中。
- 在修改线上容器、DNS 记录或反向代理配置前，先输出变更清单并等待我确认。`,
  },
  {
    id: 'troubleshoot',
    label: '故障排查专用提示词',
    client: 'Incident Runbook',
    desc: '一键引导 AI 按顺序执行「总览 → 监控 → 容器 → DNS/SNI」只读排障流程。',
    buildPrompt: ({ username, scopes }) => `请以资深 SRE 的方式，使用我当前隔离账号「${username}」（授权范围: ${scopes.join(', ')}）对 NetPulse 执行一次只读健康巡检：
1. 调用 get_system_overview 查看整体资产与告警数量；
2. 如果有权限，调用 list_monitors 检查是否存在 down 或 TLS 即将过期的监控项；
3. 如果有权限，调用 list_containers 找出异常退出或重启中的容器；
4. 如果有权限，调用 list_dns_rules / get_stream_sni_config 检查同步失败或 443 端口冲突；
5. 最后按「严重程度」输出问题清单与可执行的修复建议（不要直接执行写操作）。`,
  },
  {
    id: 'custom-gpt',
    label: 'API / cURL 调用示例',
    client: 'REST / JSON-RPC 2.0',
    desc: '用于脚本、CI/CD 或自定义 AI Agent 直接调用 /api/mcp。',
    buildPrompt: ({ endpoint, tokenSample }) => `# 1. 列出当前令牌可见的 MCP 工具
curl -sS -X POST "${endpoint}" \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer ${tokenSample}" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

# 2. 调用 get_system_overview
curl -sS -X POST "${endpoint}" \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer ${tokenSample}" \\
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_system_overview","arguments":{}}}'`,
  },
];

export const McpApiView: React.FC<McpApiViewProps> = ({ authStatus }) => {
  const [tab, setTab] = useState<McpTab>('tokens');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'info' | 'success' | 'error'; text: string } | null>(null);

  const [mcpInfo, setMcpInfo] = useState<{
    endpoint?: string;
    protocolVersion?: string;
    serverName?: string;
    tools?: Array<string | { name: string; description?: string; requiredScope?: string }>;
    resources?: Array<string | { uri: string; name?: string; description?: string }>;
    allowedScopes?: string[];
  }>({});
  const [tokens, setTokens] = useState<McpTokenItem[]>([]);
  const [logs, setLogs] = useState<McpAccessLogItem[]>([]);
  const [ownerFilter, setOwnerFilter] = useState<string>('mine');

  // Create Token Modal
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [tokenName, setTokenName] = useState('');
  const [tokenScopes, setTokenScopes] = useState<string[]>(['read']);
  const [tokenExpiry, setTokenExpiry] = useState('');
  const [newlyCreatedToken, setNewlyCreatedToken] = useState<string>('');

  // Prompt Tab
  const [selectedPromptId, setSelectedPromptId] = useState<string>(PROMPT_TEMPLATES[0].id);
  const [selectedTokenId, setSelectedTokenId] = useState<string>('');
  const [copiedKey, setCopiedKey] = useState('');

  // Playground Tab
  const [playMethod, setPlayMethod] = useState<'tools/list' | 'resources/list' | 'tools/call'>('tools/list');
  const [playTool, setPlayTool] = useState('get_system_overview');
  const [playArgs, setPlayArgs] = useState('{}');
  const [playOutput, setPlayOutput] = useState('');

  const isAdmin = !authStatus?.role || authStatus.role === 'admin';
  const currentUsername = authStatus?.username || 'admin';

  const maxAllowedScopes = useMemo(() => {
    if (mcpInfo.allowedScopes && mcpInfo.allowedScopes.length > 0) return mcpInfo.allowedScopes;
    return allowedMcpScopesForAuth(authStatus);
  }, [mcpInfo.allowedScopes, authStatus]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const scopeQuery = isAdmin && ownerFilter === 'all' ? '?scope=all' : '';
      const [infoRes, tokRes, logRes] = await Promise.all([
        apiRequest<typeof mcpInfo>('/api/mcp/info').catch(() => ({})),
        apiRequest<{ tokens?: McpTokenItem[] }>(`/api/mcp/tokens${scopeQuery}`).catch(() => ({ tokens: [] })),
        apiRequest<{ logs?: McpAccessLogItem[] }>(`/api/mcp/logs${scopeQuery ? `${scopeQuery}&limit=100` : '?limit=100'}`).catch(() => ({ logs: [] })),
      ]);
      setMcpInfo(infoRes || {});
      setTokens(tokRes.tokens || []);
      setLogs(logRes.logs || []);
    } finally {
      setLoading(false);
    }
  }, [isAdmin, ownerFilter]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const toolNames = useMemo(() => {
    return (mcpInfo.tools || []).map((t) => (typeof t === 'string' ? t : t.name));
  }, [mcpInfo.tools]);

  const endpointUrl = useMemo(() => {
    if (mcpInfo.endpoint && mcpInfo.endpoint.startsWith('http')) return mcpInfo.endpoint;
    return `${window.location.origin}${mcpInfo.endpoint || '/api/mcp'}`;
  }, [mcpInfo.endpoint]);

  const activePrompt = PROMPT_TEMPLATES.find((p) => p.id === selectedPromptId) || PROMPT_TEMPLATES[0];
  const selectedToken = tokens.find((t) => t.id === selectedTokenId) || tokens[0];

  const renderedPrompt = useMemo(() => {
    const scopes = selectedToken?.scopes?.length ? selectedToken.scopes : maxAllowedScopes;
    const sample = newlyCreatedToken || (selectedToken ? `${selectedToken.tokenPrefix || selectedToken.prefix}***` : 'npmcp_YOUR_TOKEN_HERE');
    return activePrompt.buildPrompt({
      endpoint: endpointUrl,
      username: selectedToken?.ownerUsername || currentUsername,
      role: roleLabel(selectedToken?.ownerRole || authStatus?.role),
      scopes,
      tokenSample: sample,
      tools: toolNames.length > 0 ? toolNames : ['get_system_overview', 'list_hosts', 'list_containers'],
    });
  }, [activePrompt, endpointUrl, selectedToken, maxAllowedScopes, newlyCreatedToken, currentUsername, authStatus?.role, toolNames]);

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(''), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tokenName.trim()) return;
    setBusy(true);
    try {
      const safeScopes = tokenScopes.filter((s) => maxAllowedScopes.includes(s));
      const res = await apiRequest<{ token?: McpTokenItem; plainText?: string; rawToken?: string }>('/api/mcp/tokens', {
        method: 'POST',
        body: JSON.stringify({
          name: tokenName.trim(),
          scopes: safeScopes.length > 0 ? safeScopes : ['read'],
          expiresAt: tokenExpiry.trim() || undefined,
        }),
      });
      const raw = res.plainText || res.rawToken || '';
      setNewlyCreatedToken(raw);
      setShowCreateModal(false);
      setTokenName('');
      setTokenScopes(['read']);
      setTokenExpiry('');
      setFeedback({ type: 'success', text: '个人隔离 MCP Token 已创建，明文仅展示一次，请立即复制保存。' });
      await loadAll();
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : '创建 Token 失败' });
    } finally {
      setBusy(false);
    }
  };

  const handleToggleToken = async (tok: McpTokenItem) => {
    try {
      await apiRequest(`/api/mcp/tokens/${encodeURIComponent(tok.id)}`, {
        method: 'PUT',
        body: JSON.stringify({ enabled: !tok.enabled }),
      });
      await loadAll();
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : '更新 Token 状态失败' });
    }
  };

  const handleDeleteToken = async (tok: McpTokenItem) => {
    try {
      await apiRequest(`/api/mcp/tokens/${encodeURIComponent(tok.id)}`, { method: 'DELETE' });
      setFeedback({ type: 'success', text: `已删除 Token「${tok.name}」` });
      await loadAll();
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : '删除 Token 失败' });
    }
  };

  const handleRunPlayground = async () => {
    setBusy(true);
    try {
      let parsedArgs: Record<string, unknown> = {};
      if (playMethod === 'tools/call') {
        parsedArgs = JSON.parse(playArgs || '{}') as Record<string, unknown>;
      }
      const res = await apiRequest<unknown>('/api/mcp/playground', {
        method: 'POST',
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: Date.now(),
          method: playMethod,
          params: playMethod === 'tools/call' ? { name: playTool, arguments: parsedArgs } : {},
        }),
      });
      setPlayOutput(JSON.stringify(res, null, 2));
    } catch (err) {
      setPlayOutput(err instanceof Error ? err.message : '执行失败');
    } finally {
      setBusy(false);
    }
  };

  const handleClearLogs = async () => {
    try {
      await apiRequest(`/api/mcp/logs${isAdmin && ownerFilter === 'all' ? '?scope=all' : ''}`, { method: 'DELETE' });
      setFeedback({ type: 'success', text: '已清空当前视图下的 MCP 调用日志' });
      await loadAll();
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : '清空日志失败' });
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight flex items-center gap-2">
            <Cpu className="w-5 h-5 text-blue-600 dark:text-blue-400" />
            MCP / API 网关与 AI 提示词
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            每个用户的 Token 与调用日志严格隔离；可创建作用域自动受限为当前用户 RBAC 权限的子集
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {isAdmin && (
            <select
              value={ownerFilter}
              onChange={(e) => setOwnerFilter(e.target.value)}
              className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs"
            >
              <option value="mine">仅看我的 Token 与日志</option>
              <option value="all">管理员视角：全部用户</option>
            </select>
          )}
          <button
            type="button"
            onClick={() => {
              setTokenScopes(['read']);
              setShowCreateModal(true);
            }}
            className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
          >
            <Plus className="w-3.5 h-3.5" /> 创建隔离 Token
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadAll()}
            className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> 刷新
          </button>
        </div>
      </div>

      {/* Isolation Banner */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex items-center gap-2.5 min-w-0">
          <Lock className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
          <div className="min-w-0">
            <span className="font-semibold">当前隔离上下文：</span>
            <span className="font-mono">{currentUsername}</span>
            <span className="text-slate-400 mx-1.5">·</span>
            <span>{roleLabel(authStatus?.role)}</span>
            <span className="text-slate-400 mx-1.5">·</span>
            <span className="text-slate-500">可授权作用域：</span>
            <span className="font-mono text-blue-600 dark:text-blue-400">{maxAllowedScopes.join(', ')}</span>
          </div>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <code className="px-2 py-1 rounded bg-slate-100 dark:bg-slate-800 font-mono text-[11px]">{endpointUrl}</code>
          <button
            type="button"
            onClick={() => void copyText('endpoint', endpointUrl)}
            className="h-7 px-2 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1 text-[11px]"
          >
            {copiedKey === 'endpoint' ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
            复制
          </button>
        </div>
      </div>

      {feedback && (
        <div
          className={`rounded-md border px-3.5 py-2 text-xs flex items-center justify-between gap-2 ${
            feedback.type === 'error'
              ? 'border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 text-red-700 dark:text-red-300'
              : feedback.type === 'success'
              ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300'
              : 'border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 text-blue-700 dark:text-blue-300'
          }`}
        >
          <span>{feedback.text}</span>
          <button type="button" onClick={() => setFeedback(null)} className="hover:underline">关闭</button>
        </div>
      )}

      {newlyCreatedToken && (
        <div className="rounded-lg border border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/30 p-4 space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-emerald-900 dark:text-emerald-200">新 Token 明文（仅此一次显示，请立即妥善保存）</span>
            <button type="button" onClick={() => setNewlyCreatedToken('')} className="text-emerald-700 hover:underline">隐藏</button>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <code className="flex-1 min-w-[240px] px-3 py-2 rounded bg-white dark:bg-slate-950 border border-emerald-300 dark:border-emerald-800 font-mono break-all">
              {newlyCreatedToken}
            </code>
            <button
              type="button"
              onClick={() => void copyText('newtok', newlyCreatedToken)}
              className="h-9 px-3 rounded bg-emerald-600 hover:bg-emerald-700 text-white font-medium inline-flex items-center gap-1.5"
            >
              {copiedKey === 'newtok' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedKey === 'newtok' ? '已复制' : '复制 Token'}
            </button>
          </div>
        </div>
      )}

      {/* Sub-Tabs */}
      <div className="border-b border-slate-200 dark:border-slate-800 flex items-center gap-5 text-xs font-medium overflow-x-auto">
        {([
          { id: 'tokens', label: `我的 Token (${tokens.length})`, icon: Shield },
          { id: 'prompts', label: 'AI 提示词与配置', icon: Sparkles },
          { id: 'api', label: `API 与工具清单 (${toolNames.length})`, icon: BookOpen },
          { id: 'playground', label: '在线调试台', icon: Terminal },
          { id: 'logs', label: `调用日志 (${logs.length})`, icon: Cpu },
        ] as const).map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`pb-2.5 border-b-2 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
              tab === id
                ? 'border-blue-600 text-blue-600 dark:text-blue-400'
                : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
            }`}
          >
            <Icon className="w-3.5 h-3.5" />
            {label}
          </button>
        ))}
      </div>

      {/* TAB 1: TOKENS */}
      {tab === 'tokens' && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="py-2.5 px-4 font-medium">名称 / 前缀</th>
                <th className="py-2.5 px-3 font-medium">所属用户</th>
                <th className="py-2.5 px-3 font-medium">授权作用域</th>
                <th className="py-2.5 px-3 font-medium">调用次数</th>
                <th className="py-2.5 px-3 font-medium">状态</th>
                <th className="py-2.5 px-4 font-medium text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {tokens.map((tok) => (
                <tr key={tok.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                  <td className="py-2.5 px-4">
                    <div className="font-semibold">{tok.name}</div>
                    <div className="font-mono text-[11px] text-slate-400">{tok.tokenPrefix || tok.prefix}***</div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <div className="font-mono text-slate-800 dark:text-slate-200">{tok.ownerUsername || currentUsername}</div>
                    {tok.ownerRole && <div className="text-[11px] text-slate-400">{roleLabel(tok.ownerRole)}</div>}
                  </td>
                  <td className="py-2.5 px-3">
                    <div className="flex flex-wrap gap-1">
                      {(tok.scopes || []).map((s) => (
                        <span key={s} className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono text-[11px]">
                          {s}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 font-mono tabular-nums">{tok.callCount ?? 0}</td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className={tok.enabled ? 'text-emerald-600 dark:text-emerald-400 font-medium' : 'text-slate-400'}>
                      {tok.enabled ? '启用中' : '已禁用'}
                    </span>
                  </td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-2">
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedTokenId(tok.id);
                        setTab('prompts');
                      }}
                      className="text-blue-600 dark:text-blue-400 hover:underline"
                    >
                      生成提示词
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleToggleToken(tok)}
                      className="text-slate-600 dark:text-slate-300 hover:underline"
                    >
                      {tok.enabled ? '禁用' : '启用'}
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleDeleteToken(tok)}
                      className="text-red-600 dark:text-red-400 hover:underline inline-flex items-center gap-0.5"
                    >
                      <Trash2 className="w-3 h-3" /> 删除
                    </button>
                  </td>
                </tr>
              ))}
              {tokens.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-slate-400">
                    尚未创建个人 MCP Token，点击右上角「创建隔离 Token」即可开始接入 AI 助手
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 2: AI PROMPTS */}
      {tab === 'prompts' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-4 space-y-2">
            {PROMPT_TEMPLATES.map((tpl) => (
              <button
                key={tpl.id}
                type="button"
                onClick={() => setSelectedPromptId(tpl.id)}
                className={`w-full text-left rounded-lg border p-3.5 transition-colors ${
                  selectedPromptId === tpl.id
                    ? 'border-blue-500 bg-blue-50/50 dark:bg-blue-950/25'
                    : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold">{tpl.label}</span>
                  <span className="text-[10px] font-mono text-slate-400">{tpl.client}</span>
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">{tpl.desc}</p>
              </button>
            ))}
          </div>

          <div className="lg:col-span-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold">{activePrompt.label}</h3>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  已按当前选中 Token 的账号与作用域动态生成，避免 AI 越权调用
                </p>
              </div>
              <div className="flex items-center gap-2">
                {tokens.length > 0 && (
                  <select
                    value={selectedToken?.id || ''}
                    onChange={(e) => setSelectedTokenId(e.target.value)}
                    className="h-8 px-2 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                  >
                    {tokens.map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.name} ({t.ownerUsername || currentUsername})
                      </option>
                    ))}
                  </select>
                )}
                <button
                  type="button"
                  onClick={() => void copyText('prompt', renderedPrompt)}
                  className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
                >
                  {copiedKey === 'prompt' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedKey === 'prompt' ? '已复制' : '一键复制'}
                </button>
              </div>
            </div>
            <pre className="rounded-md bg-slate-950 text-slate-100 p-4 font-mono text-[11px] leading-relaxed whitespace-pre-wrap overflow-x-auto max-h-[500px]">
              {renderedPrompt}
            </pre>
          </div>
        </div>
      )}

      {/* TAB 3: API & TOOLS */}
      {tab === 'api' && (
        <div className="space-y-4">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2 text-xs">
            <div className="font-semibold">MCP Streamable HTTP 协议信息</div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 font-mono text-[11px]">
              <div className="rounded border border-slate-200 dark:border-slate-800 p-2.5">
                <div className="text-slate-400 font-sans">Endpoint</div>
                <div className="mt-0.5 break-all">{endpointUrl}</div>
              </div>
              <div className="rounded border border-slate-200 dark:border-slate-800 p-2.5">
                <div className="text-slate-400 font-sans">Protocol Version</div>
                <div className="mt-0.5">{mcpInfo.protocolVersion || '2025-03-26'}</div>
              </div>
              <div className="rounded border border-slate-200 dark:border-slate-800 p-2.5">
                <div className="text-slate-400 font-sans">认证请求头</div>
                <div className="mt-0.5">Authorization: Bearer npmcp_...</div>
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">工具名 (Tool)</th>
                  <th className="py-2.5 px-3 font-medium">所需作用域</th>
                  <th className="py-2.5 px-4 font-medium">功能说明</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {(mcpInfo.tools || []).map((t) => {
                  const obj = typeof t === 'string' ? { name: t, requiredScope: 'read', description: '' } : t;
                  return (
                    <tr key={obj.name}>
                      <td className="py-2.5 px-4 font-mono font-semibold text-blue-600 dark:text-blue-400">{obj.name}</td>
                      <td className="py-2.5 px-3 font-mono text-[11px]">{obj.requiredScope || 'read'}</td>
                      <td className="py-2.5 px-4 text-slate-600 dark:text-slate-300">{obj.description || '-'}</td>
                    </tr>
                  );
                })}
                {(mcpInfo.tools || []).length === 0 && (
                  <tr><td colSpan={3} className="py-8 text-center text-slate-400">正在加载工具清单...</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 4: PLAYGROUND */}
      {tab === 'playground' && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={playMethod}
              onChange={(e) => setPlayMethod(e.target.value as McpTab extends never ? never : typeof playMethod)}
              className="h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
            >
              <option value="tools/list">tools/list</option>
              <option value="resources/list">resources/list</option>
              <option value="tools/call">tools/call</option>
            </select>
            {playMethod === 'tools/call' && (
              <input
                value={playTool}
                onChange={(e) => setPlayTool(e.target.value)}
                placeholder="工具名称，如 get_system_overview"
                className="h-9 px-3 w-64 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            )}
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleRunPlayground()}
              className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white font-medium inline-flex items-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> 发送请求
            </button>
          </div>
          {playMethod === 'tools/call' && (
            <textarea
              rows={4}
              value={playArgs}
              onChange={(e) => setPlayArgs(e.target.value)}
              placeholder='{"nodeId":"local"}'
              className="w-full p-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-950 text-slate-100 font-mono text-[11px]"
            />
          )}
          <pre className="rounded-md bg-slate-950 text-emerald-300 p-4 font-mono text-[11px] overflow-auto max-h-96 min-h-[160px] whitespace-pre-wrap">
            {playOutput || '// 请求结果将显示在此处（严格受当前登录用户 RBAC 权限约束）'}
          </pre>
        </div>
      )}

      {/* TAB 5: LOGS */}
      {tab === 'logs' && (
        <div className="space-y-3">
          <div className="flex justify-end">
            <button
              type="button"
              onClick={() => void handleClearLogs()}
              className="h-8 px-3 rounded-md border border-red-200 dark:border-red-900/60 text-red-600 dark:text-red-400 text-xs font-medium hover:bg-red-50 dark:hover:bg-red-950/30"
            >
              清空当前视图日志
            </button>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">时间</th>
                  <th className="py-2.5 px-3 font-medium">用户 / Token</th>
                  <th className="py-2.5 px-3 font-medium">方法 / 工具</th>
                  <th className="py-2.5 px-3 font-medium">状态 / 耗时</th>
                  <th className="py-2.5 px-4 font-medium">摘要</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {logs.map((l) => (
                  <tr key={l.id}>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                      {new Date(l.createdAt).toLocaleString()}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] whitespace-nowrap">
                      <div>{l.ownerUsername || currentUsername}</div>
                      <div className="text-slate-400">{l.tokenName}</div>
                    </td>
                    <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                      {l.method}
                      {l.toolOrResource ? <span className="text-blue-600 dark:text-blue-400 ml-1">({l.toolOrResource})</span> : null}
                    </td>
                    <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                      <span className={l.status === 'ok' ? 'text-emerald-600' : 'text-red-600'}>{l.status}</span>
                      <span className="text-slate-400 ml-1.5">{l.durationMs}ms</span>
                    </td>
                    <td className="py-2.5 px-4 text-slate-600 dark:text-slate-300 truncate max-w-[300px]">{l.summary || '-'}</td>
                  </tr>
                ))}
                {logs.length === 0 && (
                  <tr><td colSpan={5} className="py-8 text-center text-slate-400">暂无 MCP 调用记录</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Create Token Modal */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateToken}
            className="w-full max-w-lg rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4 text-xs"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">创建个人隔离 MCP / API Token</h3>
              <button type="button" onClick={() => setShowCreateModal(false)} className="text-slate-400 hover:text-slate-700">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div>
              <label className="block text-slate-500 mb-1">令牌名称 *</label>
              <input
                required
                value={tokenName}
                onChange={(e) => setTokenName(e.target.value)}
                placeholder="例如：Cursor 只读巡检"
                className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            </div>
            <div>
              <label className="block text-slate-500 mb-1.5">授权作用域（严格限制在您当前账号的权限范围内）</label>
              <div className="space-y-1.5">
                {Object.entries(SCOPE_META).map(([scope, desc]) => {
                  const allowed = maxAllowedScopes.includes(scope);
                  const checked = tokenScopes.includes(scope) && allowed;
                  return (
                    <label
                      key={scope}
                      className={`flex items-center justify-between gap-2 rounded border px-3 py-2 ${
                        allowed
                          ? 'border-slate-200 dark:border-slate-700 cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50'
                          : 'border-slate-100 dark:border-slate-800 opacity-50 cursor-not-allowed'
                      }`}
                    >
                      <span className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          disabled={!allowed}
                          checked={checked}
                          onChange={(e) => {
                            if (e.target.checked) setTokenScopes((prev) => Array.from(new Set([...prev, scope])));
                            else setTokenScopes((prev) => prev.filter((x) => x !== scope));
                          }}
                          className="rounded accent-blue-600"
                        />
                        <span className="font-mono font-medium">{scope}</span>
                        <span className="text-slate-500">{desc}</span>
                      </span>
                      {!allowed && <span className="text-[10px] text-amber-600">无此权限</span>}
                    </label>
                  );
                })}
              </div>
            </div>
            <div>
              <label className="block text-slate-500 mb-1">过期时间（可选，留空永不过期）</label>
              <input
                type="datetime-local"
                value={tokenExpiry}
                onChange={(e) => setTokenExpiry(e.target.value)}
                className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
            <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
              <button type="button" onClick={() => setShowCreateModal(false)} className="h-9 px-4 rounded-md border border-slate-200 dark:border-slate-700 font-medium">
                取消
              </button>
              <button type="submit" disabled={busy} className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white font-medium">
                {busy ? '创建中...' : '确认创建'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
