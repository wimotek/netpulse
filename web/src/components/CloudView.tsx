import React, { useEffect, useState, useCallback } from 'react';
import { Cloud, RefreshCw, Power, Play, Plus, Trash2, Crosshair } from 'lucide-react';
import { apiRequest } from '../lib/api';
import type { CloudAccount, CloudHost, OciProfile, SniperTask } from '../types';

type CloudTab = 'hosts' | 'sniper' | 'accounts' | 'oci';

export const CloudView: React.FC = () => {
  const [tab, setTab] = useState<CloudTab>('hosts');
  const [hosts, setHosts] = useState<CloudHost[]>([]);
  const [accounts, setAccounts] = useState<CloudAccount[]>([]);
  const [profiles, setProfiles] = useState<OciProfile[]>([]);
  const [snipers, setSnipers] = useState<SniperTask[]>([]);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState('');

  const [newAcct, setNewAcct] = useState({
    name: '',
    provider: 'aws',
    region: 'ap-northeast-1',
    accessKeyId: '',
    secretAccessKey: '',
  });
  const [newOci, setNewOci] = useState({
    name: '',
    region: 'ap-tokyo-1',
    tenancyOcid: '',
    userOcid: '',
    privateKeyPem: '',
  });

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [h, a, p, s] = await Promise.all([
        apiRequest<CloudHost[]>('/api/clouds/hosts').catch(() => []),
        apiRequest<CloudAccount[]>('/api/clouds/accounts').catch(() => []),
        apiRequest<OciProfile[]>('/api/oci/profiles').catch(() => []),
        apiRequest<SniperTask[]>('/api/oci/sniper').catch(() => []),
      ]);
      setHosts(Array.isArray(h) ? h : []);
      setAccounts(Array.isArray(a) ? a : []);
      setProfiles(Array.isArray(p) ? p : []);
      setSnipers(Array.isArray(s) ? s : []);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const syncAllClouds = async () => {
    setFeedback('正在同步所有多云主机状态与弹性 IP...');
    try {
      await apiRequest('/api/clouds/hosts/sync-all', { method: 'POST', body: '{}' });
      setFeedback('多云资产同步完成');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '同步失败');
    }
  };

  const hostPower = async (id: string, action: 'start' | 'stop' | 'reboot') => {
    setFeedback(`正在执行实例 ${action}...`);
    try {
      await apiRequest(`/api/clouds/hosts/${encodeURIComponent(id)}/power`, {
        method: 'POST',
        body: JSON.stringify({ action }),
      });
      setFeedback(`已发送 ${action} 指令`);
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '电源操作失败');
    }
  };

  const runSniperOnce = async (id: string) => {
    setFeedback('正在触发 OCI ARM 单次抢机探测...');
    try {
      await apiRequest(`/api/oci/sniper/${encodeURIComponent(id)}/run-once`, { method: 'POST', body: '{}' });
      setFeedback('单次探测已执行');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '执行失败');
    }
  };

  const createAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newAcct.name.trim() || !newAcct.accessKeyId.trim()) return;
    try {
      await apiRequest('/api/clouds/accounts', {
        method: 'POST',
        body: JSON.stringify(newAcct),
      });
      setNewAcct({ name: '', provider: 'aws', region: 'ap-northeast-1', accessKeyId: '', secretAccessKey: '' });
      setFeedback('云账号已加密保存');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '添加云账号失败');
    }
  };

  const createOciProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newOci.name.trim() || !newOci.tenancyOcid.trim()) return;
    try {
      await apiRequest('/api/oci/profiles', {
        method: 'POST',
        body: JSON.stringify(newOci),
      });
      setNewOci({ name: '', region: 'ap-tokyo-1', tenancyOcid: '', userOcid: '', privateKeyPem: '' });
      setFeedback('OCI API 配置已保存');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '保存 OCI 配置失败');
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">多云与 OCI 资源管理</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            统一管理 Oracle Cloud、AWS、阿里云、GCP 实例生命周期、弹性公网 IP 切换与 OCI ARM 自动抢机
          </p>
        </div>
        <button
          type="button"
          onClick={() => void syncAllClouds()}
          className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          同步全部云主机
        </button>
      </div>

      {feedback && (
        <div className="rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 px-3.5 py-2 text-xs text-blue-800 dark:text-blue-200 flex items-center justify-between">
          <span>{feedback}</span>
          <button type="button" onClick={() => setFeedback('')} className="hover:underline">关闭</button>
        </div>
      )}

      <div className="border-b border-slate-200 dark:border-slate-800 flex items-center gap-5 text-xs font-medium">
        {([
          { id: 'hosts', label: `云主机资产 (${hosts.length})` },
          { id: 'sniper', label: `OCI ARM 抢机 (${snipers.length})` },
          { id: 'accounts', label: `多云 API 账号 (${accounts.length})` },
          { id: 'oci', label: `OCI 配置 (${profiles.length})` },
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

      {tab === 'hosts' && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="py-2.5 px-4 font-medium">主机名称</th>
                <th className="py-2.5 px-4 font-medium">云厂商 / 区域</th>
                <th className="py-2.5 px-4 font-medium">公网 IP</th>
                <th className="py-2.5 px-4 font-medium">状态</th>
                <th className="py-2.5 px-4 font-medium text-right">电源控制</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {hosts.map((h) => (
                <tr key={h.id}>
                  <td className="py-2.5 px-4 font-medium">
                    <div>{h.name}</div>
                    {h.shape && <div className="text-[11px] font-mono text-slate-400">{h.shape}</div>}
                  </td>
                  <td className="py-2.5 px-4 font-mono">{h.provider} · {h.region}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-600 dark:text-slate-300">
                    <div>{h.publicIpv4 || '-'}</div>
                    {h.publicIpv6 && <div className="text-[11px] text-slate-400 truncate max-w-[200px]">{h.publicIpv6}</div>}
                  </td>
                  <td className="py-2.5 px-4">
                    <span className="inline-flex items-center gap-1.5">
                      <span className={`w-1.5 h-1.5 rounded-full ${h.state === 'RUNNING' ? 'bg-emerald-500' : 'bg-amber-500'}`} />
                      {h.state}
                    </span>
                  </td>
                  <td className="py-2.5 px-4 text-right space-x-2 whitespace-nowrap">
                    <button type="button" onClick={() => void hostPower(h.id, 'start')} className="text-emerald-600 dark:text-emerald-400 hover:underline">开机</button>
                    <button type="button" onClick={() => void hostPower(h.id, 'reboot')} className="text-blue-600 dark:text-blue-400 hover:underline">重启</button>
                    <button type="button" onClick={() => void hostPower(h.id, 'stop')} className="text-amber-600 dark:text-amber-400 hover:underline inline-flex items-center gap-0.5">
                      <Power className="w-3 h-3" /> 关机
                    </button>
                  </td>
                </tr>
              ))}
              {!loading && hosts.length === 0 && (
                <tr><td colSpan={5} className="py-8 text-center text-slate-400">暂无纳管云主机，请先配置云账号并同步</td></tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'sniper' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {snipers.map((task) => (
            <div key={task.id} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 font-medium text-sm">
                  <Crosshair className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                  {task.name}
                </div>
                <span className="text-xs font-mono text-slate-500">{task.status}</span>
              </div>
              <div className="text-xs font-mono text-slate-600 dark:text-slate-400">
                {task.shape} · {task.ocpus} OCPU / {task.memoryInGBs} GB · 间隔 {task.intervalSec}s
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                累计尝试 {task.attempts} 次 · {task.lastMessage || '等待调度'}
              </div>
              <div className="pt-2 border-t border-slate-100 dark:border-slate-800 flex justify-end">
                <button
                  type="button"
                  onClick={() => void runSniperOnce(task.id)}
                  className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs inline-flex items-center gap-1"
                >
                  <Play className="w-3 h-3" /> 立即探测一次
                </button>
              </div>
            </div>
          ))}
          {!loading && snipers.length === 0 && (
            <div className="col-span-full rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 text-center text-xs text-slate-400">
              暂无 OCI ARM 自动抢机任务
            </div>
          )}
        </div>
      )}

      {tab === 'accounts' && (
        <div className="space-y-4">
          <form onSubmit={createAccount} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 grid grid-cols-1 md:grid-cols-6 gap-2.5">
            <input
              placeholder="账号名称"
              value={newAcct.name}
              onChange={(e) => setNewAcct({ ...newAcct, name: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            />
            <select
              value={newAcct.provider}
              onChange={(e) => setNewAcct({ ...newAcct, provider: e.target.value })}
              className="h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            >
              <option value="aws">AWS</option>
              <option value="aliyun">阿里云 ECS</option>
              <option value="gcp">Google Cloud</option>
            </select>
            <input
              placeholder="Region (如 ap-northeast-1)"
              value={newAcct.region}
              onChange={(e) => setNewAcct({ ...newAcct, region: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
            />
            <input
              placeholder="Access Key ID"
              value={newAcct.accessKeyId}
              onChange={(e) => setNewAcct({ ...newAcct, accessKeyId: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
            />
            <input
              type="password"
              placeholder="Secret Access Key"
              value={newAcct.secretAccessKey}
              onChange={(e) => setNewAcct({ ...newAcct, secretAccessKey: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
            />
            <button type="submit" className="h-9 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center justify-center gap-1">
              <Plus className="w-3.5 h-3.5" /> 添加账号
            </button>
          </form>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {accounts.map((a) => (
              <div key={a.id} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex items-start justify-between">
                <div>
                  <div className="font-medium text-sm flex items-center gap-1.5">
                    <Cloud className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                    {a.name}
                  </div>
                  <div className="text-xs font-mono text-slate-500 mt-1">{a.provider.toUpperCase()} · {a.region}</div>
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    await apiRequest(`/api/clouds/accounts/${encodeURIComponent(a.id)}`, { method: 'DELETE' });
                    await loadAll();
                  }}
                  className="p-1 text-slate-400 hover:text-red-600"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'oci' && (
        <div className="space-y-4">
          <form onSubmit={createOciProfile} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
            <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5">
              <input
                placeholder="OCI 配置名称"
                value={newOci.name}
                onChange={(e) => setNewOci({ ...newOci, name: e.target.value })}
                className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
              />
              <input
                placeholder="Region (ap-tokyo-1)"
                value={newOci.region}
                onChange={(e) => setNewOci({ ...newOci, region: e.target.value })}
                className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
              />
              <input
                placeholder="Tenancy OCID"
                value={newOci.tenancyOcid}
                onChange={(e) => setNewOci({ ...newOci, tenancyOcid: e.target.value })}
                className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
              />
              <input
                placeholder="User OCID"
                value={newOci.userOcid}
                onChange={(e) => setNewOci({ ...newOci, userOcid: e.target.value })}
                className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
              />
            </div>
            <div className="flex flex-col sm:flex-row gap-2.5">
              <textarea
                rows={2}
                placeholder="粘贴 OCI API Private Key PEM (-----BEGIN RSA PRIVATE KEY-----)"
                value={newOci.privateKeyPem}
                onChange={(e) => setNewOci({ ...newOci, privateKeyPem: e.target.value })}
                className="flex-1 p-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
              />
              <button type="submit" className="sm:w-32 h-9 sm:h-auto rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium">
                保存 OCI 配置
              </button>
            </div>
          </form>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {profiles.map((p) => (
              <div key={p.id} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex items-start justify-between">
                <div className="min-w-0">
                  <div className="font-medium text-sm">{p.name}</div>
                  <div className="text-xs font-mono text-slate-500 mt-1">{p.region} · {p.fingerprint || 'RSA Key'}</div>
                  <div className="text-[11px] font-mono text-slate-400 mt-1 truncate">{p.tenancyOcid}</div>
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    await apiRequest(`/api/oci/profiles/${encodeURIComponent(p.id)}`, { method: 'DELETE' });
                    await loadAll();
                  }}
                  className="p-1 text-slate-400 hover:text-red-600"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
