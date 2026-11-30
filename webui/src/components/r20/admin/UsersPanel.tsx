import React, { useEffect, useState } from 'react';
import { PanelError } from '../PanelState';
import { StatusChip } from '../StatusChip';
import { AdminUser, Role, accessLabels, adminRequest, dateTime, errorText, passwordBytes, roleLabels, send } from './adminApi';

type Grant = { dataset_id: string; dataset_name: string; access: string };

export function UsersPanel({ me, users, error, onReload, onOpenAccess }: {
  me: { id: string };
  users: AdminUser[];
  error: string;
  onReload: () => Promise<void>;
  onOpenAccess: (datasetId: string) => void;
}) {
  const [selectedId, setSelectedId] = useState('');
  const [query, setQuery] = useState('');
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<Role>('viewer');
  const [createError, setCreateError] = useState('');
  const [creating, setCreating] = useState(false);
  const [notice, setNotice] = useState('');
  const selected = users.find(item => item.id === selectedId) ?? null;
  const visible = users.filter(item => !query.trim() || item.username.toLowerCase().includes(query.trim().toLowerCase()));
  const enabledAdmins = users.filter(item => item.role === 'admin' && !item.disabled_at).length;

  async function create(event: React.FormEvent) {
    event.preventDefault();
    if (passwordBytes(newPassword) < 12 || passwordBytes(newPassword) > 72) { setCreateError('初始密码需 12–72 字节。'); return; }
    setCreating(true); setCreateError(''); setNotice('');
    try {
      const value = await adminRequest<{ user: AdminUser }>('/users', send('POST', { username: newUsername, password: newPassword, role: newRole }));
      setNewUsername(''); setNewPassword('');
      await onReload();
      setSelectedId(value.user.id);
      setNotice(`已创建 ${value.user.username}（${roleLabels[value.user.role]}）。数据集访问需在“授权”中单独授予。`);
    } catch (cause) { setCreateError(errorText(cause)); }
    finally { setCreating(false); }
  }

  return <div className="wb-admin-users">
    <div className="wb-admin-main">
      <section className="wb-card wb-admin-create" aria-label="用户管理">
        <h3>新建用户</h3>
        <form onSubmit={create} className="wb-admin-form">
          <label>新用户名<input aria-label="新用户名" name="new-username" autoComplete="off" spellCheck={false} required minLength={2} maxLength={100} value={newUsername} onChange={event => setNewUsername(event.target.value)} /></label>
          <label>初始密码<input aria-label="初始密码" name="initial-password" autoComplete="new-password" required type="password" value={newPassword} onChange={event => setNewPassword(event.target.value)} /></label>
          <label>角色<select aria-label="新用户角色" value={newRole} onChange={event => setNewRole(event.target.value as Role)}>
            <option value="viewer">只读者</option><option value="analyst">分析员</option><option value="admin">管理员</option>
          </select></label>
          <button type="submit" className="wb-primary" disabled={creating}>创建用户</button>
        </form>
        <p className="wb-admin-note">密码 12–72 字节。只读者和分析员只能看到被授权的数据集；管理员可访问全部数据集。</p>
        {createError && <p role="alert" className="wb-admin-inline-error">{createError}</p>}
        {notice && <p role="status" className="wb-admin-inline-ok">{notice}</p>}
      </section>

      <section aria-label="用户列表" className="wb-admin-block">
        <div className="wb-admin-blockhead">
          <h3>用户 <span className="wb-mono wb-faint tabular-nums">{users.length}</span></h3>
          <label>查找<input type="search" aria-label="查找用户" placeholder="用户名…" value={query} onChange={event => setQuery(event.target.value)} /></label>
        </div>
        {error && <PanelError message={error} onRetry={() => void onReload()} retryLabel="重新读取" />}
        <div className="wb-table-wrap"><table className="wb-data-table wb-admin-table wb-admin-user-table">
          <thead><tr><th>用户名</th><th>角色</th><th>状态</th><th>在线会话</th><th>最近登录</th><th>授权数据集</th><th>操作</th></tr></thead>
          <tbody>{visible.map(item => <tr key={item.id} className={item.id === selectedId ? 'is-selected' : ''} onClick={() => setSelectedId(item.id)}>
            <td><strong>{item.username}</strong>{item.id === me.id && <span className="wb-admin-tag">当前账号</span>}</td>
            <td>{roleLabels[item.role] ?? item.role}</td>
            <td><StatusChip state={item.disabled_at ? 'cancelled' : 'succeeded'} label={item.disabled_at ? '已停用' : '启用'} /></td>
            <td className="tabular-nums">{item.active_sessions ?? 0}</td>
            <td>{dateTime(item.last_login_at)}</td>
            <td className="tabular-nums">{item.role === 'admin' ? <span className="wb-faint">全部</span> : item.dataset_grants ?? 0}</td>
            <td><button type="button" aria-label={`管理用户 ${item.username}`} onClick={event => { event.stopPropagation(); setSelectedId(item.id); }}>管理</button></td>
          </tr>)}</tbody>
        </table></div>
        {users.length >= 500 && <p className="wb-clip">列表最多显示 500 个用户。</p>}
      </section>
    </div>
    <section className="wb-card wb-admin-detail" aria-label="用户详情">
      {!selected ? <p className="wb-empty">在左侧选择一个用户</p>
        : <UserDetail key={selected.id} user={selected} self={selected.id === me.id} lastAdmin={selected.role === 'admin' && !selected.disabled_at && enabledAdmins <= 1} onChanged={onReload} onOpenAccess={onOpenAccess} />}
    </section>
  </div>;
}

function UserDetail({ user, self, lastAdmin, onChanged, onOpenAccess }: {
  user: AdminUser; self: boolean; lastAdmin: boolean; onChanged: () => Promise<void>; onOpenAccess: (datasetId: string) => void;
}) {
  const [role, setRole] = useState<Role>(user.role);
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState<'' | 'disable' | 'revoke'>('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [grants, setGrants] = useState<Grant[] | null>(null);
  const [grantError, setGrantError] = useState('');
  useEffect(() => { setRole(user.role); }, [user.role]);
  useEffect(() => {
    let alive = true;
    setGrants(null); setGrantError('');
    adminRequest<{ grants: Grant[] }>(`/users/${encodeURIComponent(user.id)}/acl`)
      .then(value => { if (alive) setGrants(value.grants ?? []); })
      .catch(cause => { if (alive) setGrantError(errorText(cause)); });
    return () => { alive = false; };
  }, [user.id, user.dataset_grants]);

  async function patch(change: Record<string, unknown>, ok: (value: { revoked_sessions: number }) => string) {
    setBusy(true); setError(''); setNotice('');
    try {
      const value = await adminRequest<{ revoked_sessions: number }>(`/users/${encodeURIComponent(user.id)}`, send('PATCH', change));
      setConfirm(''); setPassword('');
      await onChanged();
      setNotice(ok(value));
    } catch (cause) { setError(errorText(cause)); }
    finally { setBusy(false); }
  }

  const disabled = Boolean(user.disabled_at);
  const pwBytes = passwordBytes(password);
  const demoteBlocked = lastAdmin && role !== 'admin';
  return <div className="wb-admin-user">
    <div className="wb-run-head">
      <h3>{user.username}</h3>
      <StatusChip state={disabled ? 'cancelled' : 'succeeded'} label={disabled ? '已停用' : '启用'} />
      <span className="wb-run-mode">{roleLabels[user.role]}</span>
    </div>
    <p className="wb-run-ident"><span className="wb-mono">{user.id}</span></p>
    <dl className="wb-admin-facts">
      <div><dt>创建</dt><dd>{dateTime(user.created_at)}</dd></div>
      <div><dt>最近登录</dt><dd>{dateTime(user.last_login_at)}</dd></div>
      <div><dt>在线会话</dt><dd className="tabular-nums">{user.active_sessions ?? 0}</dd></div>
      {disabled && <div><dt>停用于</dt><dd>{dateTime(user.disabled_at)}</dd></div>}
    </dl>
    {error && <p role="alert" className="wb-admin-inline-error">{error}</p>}
    {notice && <p role="status" className="wb-admin-inline-ok">{notice}</p>}

    <section className="wb-run-section">
      <p className="wb-run-label">角色</p>
      <div className="wb-admin-row">
        <select aria-label="修改角色" value={role} onChange={event => setRole(event.target.value as Role)} disabled={busy}>
          <option value="viewer">只读者</option><option value="analyst">分析员</option><option value="admin">管理员</option>
        </select>
        <button type="button" disabled={busy || role === user.role || demoteBlocked} onClick={() => void patch({ role }, () => `角色已改为${roleLabels[role]}。新角色在对方下一次请求时生效。`)}>保存角色</button>
      </div>
      {demoteBlocked && <p className="wb-cta-reason">这是最后一个启用中的管理员，不能降级。</p>}
      {self && role !== 'admin' && !demoteBlocked && <p className="wb-cta-reason">降级当前账号后，你将立即失去管理员页面。</p>}
    </section>

    <section className="wb-run-section">
      <p className="wb-run-label">重置密码</p>
      <form className="wb-admin-row" onSubmit={event => { event.preventDefault(); void patch({ password }, value => `密码已重置，已注销 ${value.revoked_sessions} 个会话。请通过安全渠道把新密码交给对方。`); }}>
        <input type="password" aria-label="新密码" autoComplete="new-password" placeholder="12–72 字节" value={password} onChange={event => setPassword(event.target.value)} disabled={busy} />
        <button type="submit" disabled={busy || pwBytes < 12 || pwBytes > 72}>重置密码</button>
      </form>
      <p className="wb-admin-note">重置后对方的所有会话会被注销{self ? '（当前会话保留）' : ''}。</p>
    </section>

    <section className="wb-run-section">
      <p className="wb-run-label">会话与账号</p>
      {confirm === 'revoke' ? <div role="group" aria-label="确认注销会话" className="wb-confirm">
        <p>注销 {user.username} 的全部会话{self ? '（保留当前会话）' : ''}？对方需要重新登录。</p>
        <button type="button" className="wb-danger" disabled={busy} onClick={() => void patch({ revoke_sessions: true }, value => `已注销 ${value.revoked_sessions} 个会话。`)}>确认注销</button>
        <button type="button" onClick={() => setConfirm('')}>保留</button>
      </div> : confirm === 'disable' ? <div role="group" aria-label="确认停用" className="wb-confirm">
        <p>停用后 {user.username} 不能登录，现有会话立即失效。数据集授权与历史记录保留，可随时重新启用。</p>
        <button type="button" className="wb-danger" disabled={busy} onClick={() => void patch({ disabled: true }, value => `已停用，注销 ${value.revoked_sessions} 个会话。`)}>确认停用</button>
        <button type="button" onClick={() => setConfirm('')}>保留</button>
      </div> : <div className="wb-admin-row">
        <button type="button" disabled={busy || (user.active_sessions ?? 0) === 0 && !self} onClick={() => setConfirm('revoke')}>注销全部会话</button>
        {disabled
          ? <button type="button" className="wb-primary" disabled={busy} onClick={() => void patch({ disabled: false }, () => '已重新启用。')}>启用账号</button>
          : <button type="button" disabled={busy || self || lastAdmin} onClick={() => setConfirm('disable')}>停用账号</button>}
      </div>}
      {!disabled && self && <p className="wb-cta-reason">不能停用当前登录的账号。</p>}
      {!disabled && !self && lastAdmin && <p className="wb-cta-reason">这是最后一个启用中的管理员，不能停用。</p>}
    </section>

    <section className="wb-run-section" aria-label="该用户的数据集授权">
      <p className="wb-run-label">数据集授权</p>
      {user.role === 'admin' && <p className="wb-admin-note">管理员可访问全部数据集，下表只列出显式授权。</p>}
      {grantError ? <p role="alert" className="wb-admin-inline-error">{grantError}</p>
        : grants === null ? <p className="wb-faint" role="status">正在读取授权…</p>
        : grants.length === 0 ? <p className="wb-admin-quiet">没有显式数据集授权。</p>
        : <ul className="wb-admin-grants">{grants.map(item => <li key={item.dataset_id}>
            <button type="button" className="wb-linkish" onClick={() => onOpenAccess(item.dataset_id)}>{item.dataset_name}</button>
            <span>{accessLabels[item.access] ?? item.access}</span>
          </li>)}</ul>}
    </section>
  </div>;
}
