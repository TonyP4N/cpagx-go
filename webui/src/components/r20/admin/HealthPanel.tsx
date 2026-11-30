import React, { useCallback, useEffect, useRef, useState } from 'react';
import { PanelError, SkeletonBlock } from '../PanelState';
import { StatusChip } from '../StatusChip';
import { stateLabels } from '../navigation';
import { adminRequest, ago, alertLabels, bytes, duration, errorCategoryLabels, errorText, shortId, storageLabels, workerKindLabels } from './adminApi';

type Operations = {
  status: 'ok' | 'degraded'; observed_at: string;
  thresholds: { worker_stale_seconds: number; queue_warn_seconds: number; disk_low_bytes: number };
  queue: { eligible: number; delayed: number; running: number; oldest_eligible_wait_seconds: number; expired_leases: number; retry_queued: number; retried_jobs: number; additional_attempts: number };
  workers: { worker: string; last_seen: string; last_kind: string; age_seconds: number; online: boolean }[];
  worker_total: number; worker_fresh: number; worker_has_more: boolean;
  storage: { name: string; accessible: boolean; free_bytes: number; total_bytes: number; reason?: string }[];
  retained_error_counts: Record<string, number>;
  errors: { run_id: string; state: string; attempt: number; category: string; dataset_id?: string }[];
  error_page: { offset: number; limit: number; returned: number; total: number; has_more: boolean };
  alerts: { code: string; severity: 'critical' | 'warning'; count?: number }[];
};

const PAGE = 20;
const REFRESH_MS = 15000;

/** Read-only operational view over GET /health/operations. Counts are observations, not run outcomes. */
export function HealthPanel({ onOpenRun }: { onOpenRun: (datasetId: string, runId: string) => void }) {
  const [data, setData] = useState<Operations | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [category, setCategory] = useState('all');
  const [offset, setOffset] = useState(0);
  const generation = useRef(0);

  const load = useCallback(async () => {
    const mine = ++generation.current;
    setLoading(true);
    try {
      const value = await adminRequest<Operations>(`/health/operations?${new URLSearchParams({ limit: String(PAGE), offset: String(offset), errors: category })}`);
      if (generation.current === mine) { setData(value); setError(''); }
    } catch (cause) { if (generation.current === mine) setError(errorText(cause)); }
    finally { if (generation.current === mine) setLoading(false); }
  }, [category, offset]);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    const timer = window.setInterval(() => { if (document.visibilityState === 'visible') void load(); }, REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  if (!data && loading) return <SkeletonBlock shape="tiles" rows={6} label="正在读取运行状况…" />;
  if (!data) return error ? <PanelError message={error} onRetry={() => void load()} retryLabel="重新读取" busy={loading} /> : null;
  const q = data.queue;
  const critical = data.alerts.filter(item => item.severity === 'critical').length;
  return <div className="wb-admin-health">
    <div className="wb-admin-statusline" role="status" aria-live="polite">
      <StatusChip state={data.status === 'ok' ? 'succeeded' : critical ? 'failed' : 'cancelling'} label={data.status === 'ok' ? '正常' : critical ? `${critical} 项严重告警` : '有警告'} />
      <span className="wb-mono wb-faint">observed {new Date(data.observed_at).toLocaleTimeString('zh-CN', { hour12: false })} · 每 15 秒刷新</span>
      <button type="button" onClick={() => void load()} disabled={loading}>{loading ? '刷新中…' : '立即刷新'}</button>
    </div>
    {error && <PanelError message={'刷新失败，显示的是上一次读取的结果。' + error} />}

    <section aria-label="告警" className="wb-admin-alerts">
      {data.alerts.length === 0
        ? <p className="wb-admin-quiet">没有告警。队列、Worker 心跳与存储都在阈值内。</p>
        : <ul>{data.alerts.map(item => <li key={item.code} data-severity={item.severity}>
            <span className="wb-admin-sev wb-mono">{item.severity === 'critical' ? 'CRIT' : 'WARN'}</span>
            <span>{alertLabels[item.code] ?? item.code}</span>
            {item.count != null && item.count > 1 && <span className="tabular-nums wb-mono">×{item.count}</span>}
            <code className="wb-faint">{item.code}</code>
          </li>)}</ul>}
    </section>

    <section aria-label="队列与 Worker" className="wb-admin-tiles">
      <Tile code="QUEUE" label="可执行排队" value={q.eligible} note={q.delayed ? `另有 ${q.delayed} 个延后` : '无延后任务'} warn={q.eligible > 0 && q.oldest_eligible_wait_seconds >= data.thresholds.queue_warn_seconds} />
      <Tile code="WAIT" label="最久等待" value={duration(q.oldest_eligible_wait_seconds)} note={`阈值 ${duration(data.thresholds.queue_warn_seconds)}`} warn={q.eligible > 0 && q.oldest_eligible_wait_seconds >= data.thresholds.queue_warn_seconds} />
      <Tile code="RUN" label="执行中" value={q.running} note={q.expired_leases ? `${q.expired_leases} 个租约过期` : '租约正常'} danger={q.expired_leases > 0} />
      <Tile code="RETRY" label="等待重试" value={q.retry_queued} note={`累计重试 ${q.retried_jobs} 个任务 · 额外执行 ${q.additional_attempts} 次`} warn={q.retry_queued > 0} />
      <Tile code="WORKER" label="在线 Worker" value={`${data.worker_fresh} / ${data.worker_total}`} note={`${data.thresholds.worker_stale_seconds} 秒内有领取或心跳`} danger={q.eligible > 0 && data.worker_fresh === 0} />
    </section>

    <div className="wb-admin-split">
      <section aria-label="Worker 观测" className="wb-admin-block">
        <h3>Worker</h3>
        {data.workers.length === 0 ? <p className="wb-admin-quiet">尚未观测到 Worker。Worker 领取任务或发送心跳后出现在这里。</p> : <div className="wb-table-wrap"><table className="wb-data-table wb-admin-table">
          <thead><tr><th>状态</th><th>Worker</th><th>最近信号</th><th>时间</th></tr></thead>
          <tbody>{data.workers.map(item => <tr key={item.worker}>
            <td><StatusChip state={item.online ? 'succeeded' : 'failed'} label={item.online ? '在线' : '失联'} /></td>
            <td><code title={item.worker}>{item.worker}</code></td>
            <td>{workerKindLabels[item.last_kind] ?? item.last_kind}</td>
            <td title={new Date(item.last_seen).toLocaleString('zh-CN')}>{ago(item.age_seconds)}</td>
          </tr>)}</tbody>
        </table></div>}
        {data.worker_has_more && <p className="wb-clip">只列出最近 100 个 Worker。</p>}
      </section>
      <section aria-label="存储" className="wb-admin-block">
        <h3>存储</h3>
        <ul className="wb-admin-storage">{data.storage.map(item => {
          const used = item.total_bytes > 0 ? 1 - item.free_bytes / item.total_bytes : 0;
          const bad = !item.accessible || Boolean(item.reason) || item.free_bytes < data.thresholds.disk_low_bytes;
          return <li key={item.name} data-state={bad ? 'bad' : 'ok'}>
            <div className="wb-admin-storage-head"><strong>{storageLabels[item.name] ?? item.name}</strong><code className="wb-faint">{item.name}</code></div>
            <div className="wb-admin-meter" aria-hidden="true"><i style={{ width: `${Math.max(0, Math.min(1, used)) * 100}%` }} /></div>
            <p className="tabular-nums">{item.accessible ? `可用 ${bytes(item.free_bytes)} / ${bytes(item.total_bytes)}` : '不可访问'}{item.reason && <> · {alertLabels[item.reason] ?? item.reason}</>}</p>
          </li>;
        })}</ul>
      </section>
    </div>

    <section aria-label="保留的任务错误" className="wb-admin-block">
      <div className="wb-admin-blockhead">
        <h3>保留的任务错误</h3>
        <label>类别<select aria-label="错误类别" value={category} onChange={event => { setCategory(event.target.value); setOffset(0); }}>
          {Object.entries(errorCategoryLabels).map(([value, label]) => <option key={value} value={value}>{label}{value !== 'all' && data.retained_error_counts[value] ? ` · ${data.retained_error_counts[value]}` : ''}</option>)}
        </select></label>
      </div>
      <p className="wb-admin-note">按服务端分类统计当前保留的最后错误，不是失败率；原始错误文本在授权后的运行详情中查看。</p>
      {data.errors.length === 0 ? <p className="wb-admin-quiet">当前类别没有保留的任务错误。</p> : <div className="wb-table-wrap"><table className="wb-data-table wb-admin-table">
        <thead><tr><th>状态</th><th>类别</th><th>尝试</th><th>运行</th><th>操作</th></tr></thead>
        <tbody>{data.errors.map(item => <tr key={item.run_id}>
          <td><StatusChip state={item.state} label={stateLabels[item.state] || item.state} /></td>
          <td>{errorCategoryLabels[item.category] ?? item.category}</td>
          <td className="tabular-nums">{item.attempt}</td>
          <td><code title={item.run_id}>{shortId(item.run_id)}</code></td>
          <td>{item.dataset_id ? <button type="button" aria-label={`打开运行 ${item.run_id}`} onClick={() => onOpenRun(item.dataset_id!, item.run_id)}>打开</button> : <span className="wb-faint">无数据集绑定</span>}</td>
        </tr>)}</tbody>
      </table></div>}
      {(offset > 0 || data.error_page.has_more) && <div className="wb-admin-pager">
        <button type="button" disabled={offset === 0 || loading} onClick={() => setOffset(Math.max(0, offset - PAGE))}>上一页</button>
        <span className="tabular-nums wb-mono">{offset + 1}–{offset + data.error_page.returned} / {data.error_page.total}</span>
        <button type="button" disabled={!data.error_page.has_more || loading} onClick={() => setOffset(offset + PAGE)}>下一页</button>
      </div>}
    </section>
  </div>;
}

function Tile({ code, label, value, note, warn = false, danger = false }: { code: string; label: string; value: React.ReactNode; note?: string; warn?: boolean; danger?: boolean }) {
  return <article className="wb-admin-tile" data-tone={danger ? 'danger' : warn ? 'warn' : 'ok'}>
    <p className="wb-mono wb-faint">{code}</p>
    <h4>{label}</h4>
    <p className="wb-admin-tile-value tabular-nums">{value}</p>
    {note && <p className="wb-admin-tile-note">{note}</p>}
  </article>;
}
