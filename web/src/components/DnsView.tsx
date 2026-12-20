import React, { useEffect, useState, useCallback } from 'react';
import { Globe, Plus, RefreshCw, Trash2, Play, Radio, CheckCircle2 } from 'lucide-react';
import { apiRequest } from '../lib/api';
import type { DnsProvider, DnsRule, ManagedDomain, DnsRecordItem } from '../types';

type DnsTab = 'rules' | 'providers' | 'domains' | 'records';

export const DnsView: React.FC = () => {
  const [tab, setTab] = useState<DnsTab>('rules');
  const [providers, setProviders] = useState<DnsProvider[]>([]);
  const [rules, setRules] = useState<DnsRule[]>([]);
  const [domains, setDomains] = useState<ManagedDomain[]>([]);
  const [records, setRecords] = useState<DnsRecordItem[]>([]);
  const [publicIp, setPublicIp] = useState<{ ipv4?: string; ipv6?: string }>({});
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState('');

  // Inline create provider state
  const [newProv, setNewProv] = useState({ name: '', type: 'cloudflare', domain: '', zoneId: '', secret: '', secretId: '' });
  // Inline create rule state
  const [newRule, setNewRule] = useState({ name: '', providerId: '', domain: '', recordName: '@', ttl: 120, ipv4: '' });
  // Inline create domain state
  const [newDomain, setNewDomain] = useState({ domain: '', providerId: '' });

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [p, r, d, rec] = await Promise.all([
        apiRequest<DnsProvider[]>('/api/dns/providers').catch(() => []),
        apiRequest<DnsRule[]>('/api/dns/rules').catch(() => []),
        apiRequest<ManagedDomain[]>('/api/dns/domains').catch(() => []),
        apiRequest<DnsRecordItem[]>('/api/dns/records').catch(() => []),
      ]);
      setProviders(Array.isArray(p) ? p : []);
      setRules(Array.isArray(r) ? r : []);
      setDomains(Array.isArray(d) ? d : []);
      setRecords(Array.isArray(rec) ? rec : []);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const detectIp = async () => {
    setFeedback('正在探测当前出口公网 IP...');
    try {
      const res = await apiRequest<{ ipv4?: string; ipv6?: string }>('/api/dns/detect-ip');
      setPublicIp(res);
      setFeedback(`已探测出口 IP：IPv4=${res.ipv4 || '无'} / IPv6=${res.ipv6 || '无'}`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '公网 IP 探测失败');
    }
  };

  const triggerSync = async (ruleId?: string) => {
    setFeedback(ruleId ? '正在同步该规则...' : '正在执行全量 DNS 同步...');
    try {
      await apiRequest('/api/dns/sync', {
        method: 'POST',
        body: JSON.stringify(ruleId ? { ruleId } : {}),
      });
      setFeedback('DNS 同步已触发并完成');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '同步失败');
    }
  };

  const createProvider = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newProv.name.trim() || !newProv.secret.trim()) return;
    try {
      await apiRequest('/api/dns/providers', {
        method: 'POST',
        body: JSON.stringify(newProv),
      });
      setNewProv({ name: '', type: 'cloudflare', domain: '', zoneId: '', secret: '', secretId: '' });
      setFeedback('DNS 服务商已添加');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '添加失败');
    }
  };

  const deleteProvider = async (id: string) => {
    try {
      await apiRequest(`/api/dns/providers/${encodeURIComponent(id)}`, { method: 'DELETE' });
      setFeedback('已删除服务商');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '删除失败');
    }
  };

  const createRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRule.name.trim() || !newRule.providerId || !newRule.domain.trim()) return;
    try {
      await apiRequest('/api/dns/rules', {
        method: 'POST',
        body: JSON.stringify({
          name: newRule.name.trim(),
          providerId: newRule.providerId,
          domain: newRule.domain.trim(),
          recordName: newRule.recordName.trim() || '@',
          ttl: Number(newRule.ttl) || 120,
          enabled: true,
          autoDetectIp: !newRule.ipv4.trim(),
          ipv4Targets: newRule.ipv4.trim() ? [newRule.ipv4.trim()] : [],
        }),
      });
      setNewRule({ name: '', providerId: newRule.providerId, domain: '', recordName: '@', ttl: 120, ipv4: '' });
      setFeedback('DDNS 同步规则已创建');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '创建规则失败');
    }
  };

  const deleteRule = async (id: string) => {
    try {
      await apiRequest(`/api/dns/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
      setFeedback('已删除同步规则');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '删除失败');
    }
  };

  const createDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newDomain.domain.trim()) return;
    try {
      await apiRequest('/api/dns/domains', {
        method: 'POST',
        body: JSON.stringify(newDomain),
      });
      setNewDomain({ domain: '', providerId: '' });
      setFeedback('托管域名已添加');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '添加域名失败');
    }
  };

  const checkNs = async (id: string) => {
    setFeedback('正在检查 NS 权威解析...');
    try {
      await apiRequest(`/api/dns/domains/${encodeURIComponent(id)}/check-ns`, { method: 'POST' });
      setFeedback('NS 校验完成');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : 'NS 检查失败');
    }
  };

  const pullAllRecords = async () => {
    setFeedback('正在从各服务商拉取 DNS 记录...');
    try {
      await apiRequest('/api/dns/records/pull-all', { method: 'POST', body: '{}' });
      setFeedback('已拉取最新 DNS 记录');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '拉取失败');
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">DNS 与域名解析</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            支持 Cloudflare、DNSPod、阿里云、Route53、华为云、Porkbun 等多厂商动态解析与记录管理
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void detectIp()}
            className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
          >
            <Radio className="w-3.5 h-3.5" />
            探测公网 IP
          </button>
          <button
            type="button"
            onClick={() => void triggerSync()}
            className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" />
            立即全量同步
          </button>
        </div>
      </div>

      {feedback && (
        <div className="rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 px-3.5 py-2 text-xs text-blue-800 dark:text-blue-200 flex items-center justify-between">
          <span>{feedback}</span>
          <button type="button" onClick={() => setFeedback('')} className="text-blue-600 dark:text-blue-400 hover:underline">
            关闭
          </button>
        </div>
      )}

      {(publicIp.ipv4 || publicIp.ipv6) && (
        <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-2.5 text-xs font-mono flex flex-wrap gap-6">
          <span>出口 IPv4: <strong>{publicIp.ipv4 || '-'}</strong></span>
          <span>出口 IPv6: <strong>{publicIp.ipv6 || '-'}</strong></span>
        </div>
      )}

      {/* Sub-navigation */}
      <div className="border-b border-slate-200 dark:border-slate-800 flex items-center gap-5 text-xs font-medium">
        {([
          { id: 'rules', label: `同步规则 (${rules.length})` },
          { id: 'providers', label: `服务商 (${providers.length})` },
          { id: 'domains', label: `托管域名 (${domains.length})` },
          { id: 'records', label: `解析记录 (${records.length})` },
        ] as const).map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setTab(item.id)}
            className={`pb-2.5 border-b-2 transition-colors ${
              tab === item.id
                ? 'border-blue-600 text-blue-600 dark:text-blue-400'
                : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>

      {tab === 'rules' && (
        <div className="space-y-4">
          <form onSubmit={createRule} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 grid grid-cols-1 md:grid-cols-6 gap-2.5">
            <input
              placeholder="规则名称"
              value={newRule.name}
              onChange={(e) => setNewRule({ ...newRule, name: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            />
            <select
              value={newRule.providerId}
              onChange={(e) => setNewRule({ ...newRule, providerId: e.target.value })}
              className="h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            >
              <option value="">选择 DNS 服务商</option>
              {providers.map((p) => (
                <option key={p.id} value={p.id}>{p.name} ({p.type})</option>
              ))}
            </select>
            <input
              placeholder="主域名 (example.com)"
              value={newRule.domain}
              onChange={(e) => setNewRule({ ...newRule, domain: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
            />
            <input
              placeholder="主机记录 (@ / www)"
              value={newRule.recordName}
              onChange={(e) => setNewRule({ ...newRule, recordName: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
            />
            <input
              placeholder="指定 IPv4（留空自动探测）"
              value={newRule.ipv4}
              onChange={(e) => setNewRule({ ...newRule, ipv4: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
            />
            <button
              type="submit"
              className="h-9 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center justify-center gap-1.5"
            >
              <Plus className="w-3.5 h-3.5" /> 添加规则
            </button>
          </form>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">规则</th>
                  <th className="py-2.5 px-4 font-medium">域名记录</th>
                  <th className="py-2.5 px-4 font-medium">目标 IP</th>
                  <th className="py-2.5 px-4 font-medium">状态</th>
                  <th className="py-2.5 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {rules.map((r) => (
                  <tr key={r.id}>
                    <td className="py-2.5 px-4 font-medium">{r.name}</td>
                    <td className="py-2.5 px-4 font-mono">{r.recordName === '@' ? r.domain : `${r.recordName}.${r.domain}`}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-600 dark:text-slate-300">
                      {[...(r.ipv4Targets || []), ...(r.ipv6Targets || [])].join(', ') || (r.autoDetectIp ? '自动探测' : '-')}
                    </td>
                    <td className="py-2.5 px-4">
                      <span className="inline-flex items-center gap-1.5">
                        <span className={`w-1.5 h-1.5 rounded-full ${r.lastStatus === 'error' ? 'bg-red-500' : 'bg-emerald-500'}`} />
                        {r.lastStatus || (r.enabled ? '就绪' : '已停用')}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-right space-x-2 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => void triggerSync(r.id)}
                        className="text-blue-600 dark:text-blue-400 hover:underline"
                      >
                        同步
                      </button>
                      <button
                        type="button"
                        onClick={() => void deleteRule(r.id)}
                        className="text-red-600 dark:text-red-400 hover:underline"
                      >
                        删除
                      </button>
                    </td>
                  </tr>
                ))}
                {!loading && rules.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-slate-400">
                      暂无 DNS 同步规则，请先添加服务商并创建规则
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'providers' && (
        <div className="space-y-4">
          <form onSubmit={createProvider} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 grid grid-cols-1 md:grid-cols-6 gap-2.5">
            <input
              placeholder="名称 (如 Cloudflare 主账号)"
              value={newProv.name}
              onChange={(e) => setNewProv({ ...newProv, name: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            />
            <select
              value={newProv.type}
              onChange={(e) => setNewProv({ ...newProv, type: e.target.value })}
              className="h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            >
              <option value="cloudflare">Cloudflare</option>
              <option value="dnspod">DNSPod / 腾讯云</option>
              <option value="aliyun">阿里云 DNS</option>
              <option value="route53">AWS Route53</option>
              <option value="huawei">华为云 DNS</option>
              <option value="porkbun">Porkbun</option>
              <option value="webhook">自定义 Webhook</option>
            </select>
            <input
              placeholder="Secret ID / AccessKey（可选）"
              value={newProv.secretId}
              onChange={(e) => setNewProv({ ...newProv, secretId: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
            />
            <input
              type="password"
              placeholder="API Token / Secret Key"
              value={newProv.secret}
              onChange={(e) => setNewProv({ ...newProv, secret: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
            />
            <input
              placeholder="默认 Zone ID / 域名"
              value={newProv.zoneId}
              onChange={(e) => setNewProv({ ...newProv, zoneId: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
            />
            <button
              type="submit"
              className="h-9 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center justify-center gap-1.5"
            >
              <Plus className="w-3.5 h-3.5" /> 添加服务商
            </button>
          </form>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {providers.map((p) => (
              <div key={p.id} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <Globe className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0" />
                    <span className="font-medium text-sm truncate">{p.name}</span>
                  </div>
                  <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 font-mono">
                    {p.type} {p.zoneId ? `· ${p.zoneId}` : ''}
                  </div>
                  <div className="mt-2 text-xs text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    {p.hasCredentials ? '凭据已 AES-256-GCM 加密存储' : '未配置凭据'}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => void deleteProvider(p.id)}
                  className="p-1.5 rounded text-slate-400 hover:text-red-600 hover:bg-red-50 dark:hover:bg-red-950/30"
                  title="删除"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'domains' && (
        <div className="space-y-4">
          <form onSubmit={createDomain} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex flex-wrap gap-2.5">
            <input
              placeholder="输入托管域名 (例如 example.com)"
              value={newDomain.domain}
              onChange={(e) => setNewDomain({ ...newDomain, domain: e.target.value })}
              className="flex-1 min-w-[200px] h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
            />
            <select
              value={newDomain.providerId}
              onChange={(e) => setNewDomain({ ...newDomain, providerId: e.target.value })}
              className="h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            >
              <option value="">关联服务商（可选）</option>
              {providers.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
            <button type="submit" className="h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium">
              添加域名
            </button>
          </form>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">域名</th>
                  <th className="py-2.5 px-4 font-medium">权威 NS 状态</th>
                  <th className="py-2.5 px-4 font-medium">实际 NS</th>
                  <th className="py-2.5 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {domains.map((d) => (
                  <tr key={d.id}>
                    <td className="py-2.5 px-4 font-mono font-medium">{d.domain}</td>
                    <td className="py-2.5 px-4">{d.nsStatus || '未校验'}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-500">{(d.actualNs || []).join(', ') || '-'}</td>
                    <td className="py-2.5 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => void checkNs(d.id)}
                        className="text-blue-600 dark:text-blue-400 hover:underline"
                      >
                        校验 NS
                      </button>
                    </td>
                  </tr>
                ))}
                {domains.length === 0 && (
                  <tr><td colSpan={4} className="py-8 text-center text-slate-400">暂无托管域名</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'records' && (
        <div className="space-y-3">
          <div className="flex justify-end">
            <button
              type="button"
              onClick={() => void pullAllRecords()}
              className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
            >
              <RefreshCw className="w-3.5 h-3.5" /> 从云端拉取全部记录
            </button>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">类型</th>
                  <th className="py-2.5 px-4 font-medium">记录名</th>
                  <th className="py-2.5 px-4 font-medium">记录值</th>
                  <th className="py-2.5 px-4 font-medium">TTL</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {records.map((rec) => (
                  <tr key={rec.id}>
                    <td className="py-2.5 px-4 font-mono font-semibold">{rec.type}</td>
                    <td className="py-2.5 px-4 font-mono">{rec.name}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-600 dark:text-slate-300 max-w-md truncate">{rec.value}</td>
                    <td className="py-2.5 px-4 font-mono tabular-nums">{rec.ttl}</td>
                  </tr>
                ))}
                {records.length === 0 && (
                  <tr><td colSpan={4} className="py-8 text-center text-slate-400">暂无解析记录</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
