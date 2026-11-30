import React, { useCallback, useEffect, useRef, useState } from 'react';
import { PanelError, SkeletonBlock } from '../PanelState';
import { AdminUser, DatasetRef, actionLabel, adminRequest, auditActionGroups, dateTime, errorText, outcomeTone, shortId } from './adminApi';

type AuditEvent = {
  id: number; occurred_at: string; user_id: string | null; username: string | null;
  dataset_id: string | null; dataset_name: string | null; job_id: string | null;
  action: string; outcome: string; details: { object?: string } | null;
};
type Page = { events: AuditEvent[]; has_more: boolean; next_before: number | null };

const PAGE = 100;

/** Append-only audit trail, newest first. Filters run on the server; paging is by event id. */
export function AuditPanel({ users, datasets, onOpenRun }: { users: AdminUser[]; datasets: DatasetRef[]; onOpenRun: (datasetId: string, runId: string) => void }) {
  const [action, setAction] = useState('');
  const [userId, setUserId] = useState('');
  const [datasetId, setDatasetId] = useState('');
  const [problems, setProblems] = useState(false);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [next, setNext] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const generation = useRef(0);

  const query = useCallback((before?: number) => {
    const params = new URLSearchParams({ limit: String(PAGE) });
    if (before) params.set('before', String(before));
    if (action) params.set('action', action);
    if (userId) params.set('user_id', userId);
    if (datasetId) params.set('dataset_id', datasetId);
    if (problems) params.set('problems', '1');
    return '/audit?' + params;
  }, [action, userId, datasetId, problems]);

  const load = useCallback(async (more = false) => {
    const mine = ++generation.current;
    setLoading(true); setError('');
    if (!more) { setEvents([]); setNext(null); }
    try {
      const value = await adminRequest<Page>(query(more ? next ?? undefined : undefined));
      if (generation.current !== mine) return;
      setEvents(previous => more ? [...previous, ...value.events] : value.events);
      setNext(value.has_more ? value.next_before : null);
    } catch (cause) { if (generation.current === mine) setError(errorText(cause)); }
    finally { if (generation.current === mine) setLoading(false); }
  }, [query, next]);

  // Reload from the newest event whenever a filter changes.
  useEffect(() => { void load(false); }, [query]); // eslint-disable-line react-hooks/exhaustive-deps

  const filtered = Boolean(action || userId || datasetId || problems);
  return <div className="wb-admin-audit">
    <div className="wb-tasks-toolbar wb-admin-filters" role="search" aria-label="审计筛选">
      <label>操作<select aria-label="按操作筛选" value={action} onChange={event => setAction(event.target.value)}>
        <option value="">全部操作</option>
        {auditActionGroups.map(([group, items]) => <optgroup key={group} label={group}>{items.map(([code, label]) => <option key={code} value={code}>{label}</option>)}</optgroup>)}
      </select></label>
      <label>用户<select aria-label="按用户筛选" value={userId} onChange={event => setUserId(event.target.value)}>
        <option value="">全部用户</option>
        {users.map(item => <option key={item.id} value={item.id}>{item.username}</option>)}
      </select></label>
      <label>数据集<select aria-label="按数据集筛选" value={datasetId} onChange={event => setDatasetId(event.target.value)}>
        <option value="">全部数据集</option>
        {datasets.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
      </select></label>
      <label className="wb-admin-check"><input type="checkbox" checked={problems} onChange={event => setProblems(event.target.checked)} />仅拒绝与失败</label>
      {filtered && <button type="button" onClick={() => { setAction(''); setUserId(''); setDatasetId(''); setProblems(false); }}>清除筛选</button>}
      <button type="button" onClick={() => void load(false)} disabled={loading}>刷新</button>
    </div>
    <p className="wb-admin-note">记录写入后不可修改。对象列是服务端标识，不含密码、请求正文或文件路径。</p>
    {error && <PanelError message={error} onRetry={() => void load(false)} retryLabel="重新读取" busy={loading} />}
    {loading && events.length === 0 ? <SkeletonBlock rows={6} label="正在读取审计记录…" />
      : events.length === 0 && !error ? <p className="wb-admin-quiet">{filtered ? '没有符合筛选的记录。' : '还没有审计记录。'}</p>
      : events.length > 0 && <div className="wb-table-wrap"><table className="wb-data-table wb-admin-table wb-admin-audit-table">
        <thead><tr><th>时间</th><th>用户</th><th>操作</th><th>结果</th><th>数据集</th><th>运行</th><th>对象</th></tr></thead>
        <tbody>{events.map(item => <tr key={item.id} data-tone={outcomeTone(item.outcome)}>
          <td className="tabular-nums" title={`#${item.id}`}>{dateTime(item.occurred_at)}</td>
          <td>{item.username ?? (item.user_id ? <code>{shortId(item.user_id)}</code> : <span className="wb-faint">匿名</span>)}</td>
          <td><span>{actionLabel(item.action)}</span>{actionLabel(item.action) !== item.action && <code className="wb-faint wb-admin-code">{item.action}</code>}</td>
          <td><span className={`wb-admin-outcome is-${outcomeTone(item.outcome)}`}>{item.outcome}</span></td>
          <td>{item.dataset_name ?? (item.dataset_id ? <code>{shortId(item.dataset_id)}</code> : '—')}</td>
          <td>{item.job_id ? item.dataset_id
            ? <button type="button" className="wb-linkish" aria-label={`打开运行 ${item.job_id}`} onClick={() => onOpenRun(item.dataset_id!, item.job_id!)}><code>{shortId(item.job_id)}</code></button>
            : <code title={item.job_id}>{shortId(item.job_id)}</code> : '—'}</td>
          <td className="wb-admin-object">{item.details?.object ? <code title={item.details.object}>{item.details.object}</code> : '—'}</td>
        </tr>)}</tbody>
      </table></div>}
    {next && <div className="wb-admin-pager"><button type="button" disabled={loading} onClick={() => void load(true)}>{loading ? '读取中…' : `加载更早的 ${PAGE} 条`}</button></div>}
  </div>;
}
