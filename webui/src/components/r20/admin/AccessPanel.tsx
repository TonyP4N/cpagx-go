import React, { useCallback, useEffect, useRef, useState } from 'react';
import { EmptyState, PanelError, SkeletonBlock } from '../PanelState';
import { StatusChip } from '../StatusChip';
import { AdminUser, DatasetRef, accessLabels, adminRequest, errorText, roleLabels, send } from './adminApi';

type Grant = { user_id: string; username: string; role: string; disabled_at: string | null; access: string };

/** Who can open one dataset, plus grant and remove. Owner rows are provenance and stay. */
export function AccessPanel({ datasets, users, datasetId, onDataset, onChanged }: {
  datasets: DatasetRef[];
  users: AdminUser[];
  datasetId: string;
  onDataset: (id: string) => void;
  onChanged: () => void;
}) {
  const [grants, setGrants] = useState<Grant[] | null>(null);
  const [error, setError] = useState('');
  const [actionError, setActionError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [userId, setUserId] = useState('');
  const [access, setAccess] = useState<'viewer' | 'analyst'>('viewer');
  const [confirmUser, setConfirmUser] = useState('');
  const dataset = datasets.find(item => item.id === datasetId);

  // Only the latest request for the dataset on screen may update the list, so a
  // slow response for a previously selected dataset never relabels its grants.
  const latest = useRef(0);
  const load = useCallback(async () => {
    const mine = ++latest.current;
    setGrants(null); setError('');
    if (!datasetId) return;
    try {
      const value = await adminRequest<{ dataset_id: string; grants: Grant[] }>(`/datasets/${encodeURIComponent(datasetId)}/acl`);
      if (latest.current === mine && value.dataset_id === datasetId) setGrants(value.grants ?? []);
    } catch (cause) { if (latest.current === mine) setError(errorText(cause)); }
  }, [datasetId]);
  useEffect(() => { setConfirmUser(''); setActionError(''); setNotice(''); void load(); }, [load]);

  const granted = new Set((grants ?? []).map(item => item.user_id));
  const candidates = users.filter(item => item.role !== 'admin' && !item.disabled_at);

  async function grant(event: React.FormEvent) {
    event.preventDefault();
    if (!datasetId || !userId) return;
    setBusy(true); setActionError(''); setNotice('');
    try {
      await adminRequest(`/datasets/${encodeURIComponent(datasetId)}/acl`, send('POST', { user_id: userId, access }));
      const name = users.find(item => item.id === userId)?.username ?? userId;
      setUserId('');
      await load(); onChanged();
      setNotice(`已授予 ${name}「${accessLabels[access]}」权限。`);
    } catch (cause) { setActionError(errorText(cause)); }
    finally { setBusy(false); }
  }

  async function revoke(item: Grant) {
    setBusy(true); setActionError(''); setNotice('');
    try {
      await adminRequest(`/datasets/${encodeURIComponent(datasetId)}/acl/${encodeURIComponent(item.user_id)}`, send('DELETE'));
      setConfirmUser('');
      await load(); onChanged();
      setNotice(`已移除 ${item.username} 的访问权限。对方的下一次请求即被拒绝。`);
    } catch (cause) { setActionError(errorText(cause)); }
    finally { setBusy(false); }
  }

  return <div className="wb-admin-access">
    <div className="wb-admin-blockhead">
      <label className="wb-admin-wide">数据集<select aria-label="授权数据集" value={datasetId} onChange={event => onDataset(event.target.value)}>
        {!datasetId && <option value="">选择数据集</option>}
        {datasets.map(item => <option key={item.id} value={item.id}>{item.name}{item.batch ? ` · ${item.batch}` : ''}</option>)}
      </select></label>
    </div>
    {!datasets.length ? <EmptyState code="NO DATASET" title="还没有数据集"><p>创建数据集后可在这里管理访问权限。</p></EmptyState>
      : !dataset ? <EmptyState code="SELECT" title="选择一个数据集"><p>选择后列出可以访问它的账号。</p></EmptyState>
      : <>
        <section className="wb-card" aria-label="数据集授权">
          <h3>授予访问</h3>
          <form onSubmit={grant} className="wb-admin-form">
            <label>用户<select aria-label="授权用户" required value={userId} onChange={event => setUserId(event.target.value)}>
              <option value="">选择用户</option>
              {candidates.map(item => <option key={item.id} value={item.id}>{item.username}{granted.has(item.id) ? '（已有授权，将更新）' : ''}</option>)}
            </select></label>
            <label>级别<select aria-label="授权级别" value={access} onChange={event => setAccess(event.target.value as 'viewer' | 'analyst')}>
              <option value="viewer">只读</option><option value="analyst">分析</option>
            </select></label>
            <button type="submit" className="wb-primary" disabled={busy || !userId}>保存授权</button>
          </form>
          <p className="wb-admin-note">只读：查看原件、配置和结果。分析：另可上传、保存配置、预检和提交运行（账号角色为只读者时仍只读）。管理员账号不需要授权。</p>
          {actionError && <p role="alert" className="wb-admin-inline-error">{actionError}</p>}
          {notice && <p role="status" className="wb-admin-inline-ok">{notice}</p>}
        </section>
        <section className="wb-admin-block" aria-label="当前授权">
          <h3>可以访问「{dataset.name}」的账号</h3>
          {error ? <PanelError message={error} onRetry={() => void load()} retryLabel="重新读取" />
            : grants === null ? <SkeletonBlock rows={3} label="正在读取授权…" />
            : grants.length === 0 ? <p className="wb-admin-quiet">没有显式授权。只有管理员可以访问这个数据集。</p>
            : <div className="wb-table-wrap"><table className="wb-data-table wb-admin-table">
              <thead><tr><th>用户</th><th>账号角色</th><th>账号状态</th><th>数据集权限</th><th>操作</th></tr></thead>
              <tbody>{grants.map(item => <tr key={item.user_id}>
                <td><strong>{item.username}</strong></td>
                <td>{roleLabels[item.role as keyof typeof roleLabels] ?? item.role}</td>
                <td><StatusChip state={item.disabled_at ? 'cancelled' : 'succeeded'} label={item.disabled_at ? '已停用' : '启用'} /></td>
                <td>{accessLabels[item.access] ?? item.access}{item.access === 'analyst' && item.role === 'viewer' && <span className="wb-admin-tag" title="账号角色为只读者，写操作仍被拒绝">实际只读</span>}</td>
                <td>{item.access === 'owner' ? <span className="wb-faint">创建者，不可移除</span>
                  : confirmUser === item.user_id ? <span role="group" aria-label={`确认移除 ${item.username}`} className="wb-admin-confirm-inline">
                      <button type="button" className="wb-danger" disabled={busy} onClick={() => void revoke(item)}>确认移除</button>
                      <button type="button" onClick={() => setConfirmUser('')}>保留</button>
                    </span>
                  : <button type="button" aria-label={`移除 ${item.username} 的访问`} disabled={busy} onClick={() => setConfirmUser(item.user_id)}>移除</button>}</td>
              </tr>)}</tbody>
            </table></div>}
        </section>
      </>}
  </div>;
}
