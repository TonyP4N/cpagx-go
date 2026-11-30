import React, { useCallback, useEffect, useId, useRef, useState } from 'react';
import { PageToolbar } from '../PageToolbar';
import { AccessPanel } from './AccessPanel';
import { AuditPanel } from './AuditPanel';
import { HealthPanel } from './HealthPanel';
import { UsersPanel } from './UsersPanel';
import { AdminUser, DatasetRef, adminRequest, errorText } from './adminApi';

export type AdminTab = 'health' | 'users' | 'access' | 'audit';
const tabs: { id: AdminTab; label: string; code: string }[] = [
  { id: 'health', label: '运行状况', code: 'HEALTH' },
  { id: 'users', label: '用户', code: 'USERS' },
  { id: 'access', label: '授权', code: 'ACCESS' },
  { id: 'audit', label: '审计', code: 'AUDIT' },
];

function readTab(): AdminTab {
  if (typeof window === 'undefined') return 'health';
  const raw = new URLSearchParams(window.location.search).get('tab');
  return tabs.some(item => item.id === raw) ? raw as AdminTab : 'health';
}

/** Administrator-only console. The server enforces every boundary; hiding it is only navigation. */
export default function AdminConsole({ me, datasets, currentDatasetId, onOpenRun }: {
  me: { id: string; username: string };
  datasets: DatasetRef[];
  currentDatasetId?: string;
  onOpenRun: (datasetId: string, runId: string) => void;
}) {
  const uid = useId();
  const [tab, setTabState] = useState<AdminTab>('health');
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [usersError, setUsersError] = useState('');
  const [accessDataset, setAccessDataset] = useState(currentDatasetId || '');

  useEffect(() => { setTabState(readTab()); }, []);
  useEffect(() => { if (currentDatasetId) setAccessDataset(currentDatasetId); }, [currentDatasetId]);
  useEffect(() => { if (!accessDataset && datasets.length) setAccessDataset(datasets[0].id); }, [accessDataset, datasets]);

  // Mutations reload the list; only the newest response may replace it.
  const usersGeneration = useRef(0);
  const loadUsers = useCallback(async () => {
    const mine = ++usersGeneration.current;
    try {
      const value = await adminRequest<{ users: AdminUser[] }>('/users');
      if (usersGeneration.current === mine) { setUsers(value.users ?? []); setUsersError(''); }
    } catch (cause) { if (usersGeneration.current === mine) setUsersError(errorText(cause)); }
  }, []);
  useEffect(() => { void loadUsers(); }, [loadUsers]);

  function setTab(next: AdminTab) {
    setTabState(next);
    const url = new URL(window.location.href);
    if (next === 'health') url.searchParams.delete('tab'); else url.searchParams.set('tab', next);
    history.replaceState(history.state, '', url.pathname + url.search);
  }

  return <section className="wb-admin" aria-label="系统管理">
    <PageToolbar title="系统管理"><p>账号、数据集授权、执行队列与审计。仅管理员可见，所有操作写入审计。</p></PageToolbar>
    <div className="wb-admin-tabs" role="tablist" aria-label="管理内容">{tabs.map((item, index) => <button key={item.id} id={`${uid}-${item.id}-tab`} type="button" role="tab"
      aria-controls={`${uid}-${item.id}-panel`} aria-selected={tab === item.id} tabIndex={tab === item.id ? 0 : -1}
      onClick={() => setTab(item.id)} onKeyDown={event => {
        const next = event.key === 'ArrowRight' ? (index + 1) % tabs.length : event.key === 'ArrowLeft' ? (index + tabs.length - 1) % tabs.length : event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : -1;
        if (next >= 0) { event.preventDefault(); setTab(tabs[next].id); document.getElementById(`${uid}-${tabs[next].id}-tab`)?.focus(); }
      }}><span className="wb-mono wb-admin-tabcode" aria-hidden="true">{item.code}</span>{item.label}</button>)}</div>
    {tabs.map(item => <div key={item.id} id={`${uid}-${item.id}-panel`} role="tabpanel" aria-labelledby={`${uid}-${item.id}-tab`} hidden={tab !== item.id} className="wb-admin-panel">
      {tab === item.id && item.id === 'health' && <HealthPanel onOpenRun={onOpenRun} />}
      {tab === item.id && item.id === 'users' && <UsersPanel me={me} users={users} error={usersError} onReload={loadUsers} onOpenAccess={id => { setAccessDataset(id); setTab('access'); }} />}
      {tab === item.id && item.id === 'access' && <AccessPanel datasets={datasets} users={users} datasetId={accessDataset} onDataset={setAccessDataset} onChanged={() => void loadUsers()} />}
      {tab === item.id && item.id === 'audit' && <AuditPanel users={users} datasets={datasets} onOpenRun={onOpenRun} />}
    </div>)}
  </section>;
}
