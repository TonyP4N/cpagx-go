import React, { useEffect, useMemo, useState } from 'react';

type Row = Record<string, any>;
type ConfigRef = { id: string; kind: string; version: number; config_fingerprint?: string };
type Leaf = { path: string; value: string; key: string };

async function readConfig(datasetId: string, configId: string, signal: AbortSignal): Promise<Row> {
  const response = await fetch('/api/v3/datasets/' + encodeURIComponent(datasetId) + '/configs/' + encodeURIComponent(configId), { credentials: 'same-origin', cache: 'no-store', signal });
  if (!response.ok) throw new Error('配置无法读取（HTTP ' + response.status + '）。请刷新并检查数据集权限。');
  const value = await response.json();
  if (value.config?.id !== configId) throw new Error('配置版本不一致，请重新选择。');
  return value.document ?? {};
}

/** Flatten to dotted leaf paths. Arrays of objects display as a count so long mapping tables stay readable,
 * but `key` keeps their full content so an edited entry still counts as a change. */
function flatten(value: unknown, prefix = '', out: Leaf[] = []): Leaf[] {
  if (Array.isArray(value)) {
    if (value.every(item => item === null || typeof item !== 'object')) out.push({ path: prefix, value: JSON.stringify(value), key: JSON.stringify(value) });
    else out.push({ path: prefix, value: `[${value.length} 项]`, key: JSON.stringify(value) });
  } else if (value && typeof value === 'object') {
    const entries = Object.entries(value as Row);
    if (!entries.length) out.push({ path: prefix, value: '{}', key: '{}' });
    entries.forEach(([key, child]) => flatten(child, prefix ? prefix + '.' + key : key, out));
  } else {
    const text = typeof value === 'string' ? value : JSON.stringify(value);
    out.push({ path: prefix, value: text, key: JSON.stringify(value) ?? 'undefined' });
  }
  return out;
}

function rangeText(profile: Row) {
  const declared = profile.source_provenance?.collection_range;
  if (typeof declared === 'string') return declared;
  if (declared && (declared.start || declared.end)) return [declared.start || '起点未知', declared.end || '终点未知'].join(' 至 ');
  return '未声明';
}

/** Structured reading of one immutable config version, with a diff against the previous version of the same kind. */
export default function ConfigDetails({ datasetId, configId, configs = [] }: { datasetId: string; configId: string; configs?: ConfigRef[] }) {
  const current = configs.find(item => item.id === configId);
  const previous = useMemo(() => current ? configs.filter(item => item.kind === current.kind && item.version < current.version).sort((a, b) => b.version - a.version)[0] : undefined, [configs, current]);
  const [profile, setProfile] = useState<Row>();
  const [before, setBefore] = useState<Row | null>(null);
  const [error, setError] = useState('');
  const [onlyChanges, setOnlyChanges] = useState(false);
  useEffect(() => {
    const abort = new AbortController();
    setProfile(undefined); setBefore(null); setError('');
    readConfig(datasetId, configId, abort.signal).then(value => { if (!abort.signal.aborted) setProfile(value); }).catch(cause => { if (!abort.signal.aborted) setError(String(cause.message)); });
    if (previous) readConfig(datasetId, previous.id, abort.signal).then(value => { if (!abort.signal.aborted) setBefore(value); }).catch(() => { /* diff is optional */ });
    return () => abort.abort();
  }, [datasetId, configId, previous]);
  const rows = useMemo(() => {
    if (!profile) return [];
    const now = flatten(profile), then = before ? new Map(flatten(before).map(leaf => [leaf.path, leaf])) : null;
    const seen = new Set(now.map(leaf => leaf.path));
    const list = now.map(leaf => { const prior = then?.get(leaf.path); return { path: leaf.path, value: leaf.value, change: !then ? 'same' : !prior ? 'added' : prior.key !== leaf.key ? 'changed' : 'same', old: prior?.value }; });
    if (then) then.forEach((prior, path) => { if (!seen.has(path)) list.push({ path, value: '—', change: 'removed', old: prior.value }); });
    return list;
  }, [profile, before]);
  if (!profile) return <p className="wb-cfg-status" role={error ? 'alert' : 'status'}>{error || '正在读取配置…'}</p>;
  const counts = { changed: rows.filter(r => r.change === 'changed').length, added: rows.filter(r => r.change === 'added').length, removed: rows.filter(r => r.change === 'removed').length };
  const mappings = Array.isArray(profile.mappings) ? profile.mappings : [];
  const visible = onlyChanges ? rows.filter(row => row.change !== 'same') : rows;
  return <section className="wb-profile" aria-label="配置覆盖与设备映射">
    <dl className="wb-cfg-facts">
      <div><dt>声明的采集范围</dt><dd>{rangeText(profile)}</dd></div>
      <div><dt>时区依据</dt><dd>{String(profile.source_provenance?.timezone_basis || '未声明')}</dd></div>
      <div><dt>设备映射</dt><dd>{mappings.length} 项</dd></div>
      <div><dt>规则版本</dt><dd className="wb-mono">{profile.rule_version || '未声明'}</dd></div>
    </dl>
    <div className="wb-cfg-diffbar">
      {previous ? <span>相对 <b className="wb-mono">{previous.kind} v{previous.version}</b>：{before ? <><span className="wb-d-chg">{counts.changed} 项变更</span> · <span className="wb-d-add">{counts.added} 新增</span> · <span className="wb-d-del">{counts.removed} 删除</span></> : '正在读取上一版本…'}</span> : <span>首个 {current?.kind ?? ''} 版本，无可比较的上一版本</span>}
      {previous && before && <label className="wb-cfg-only"><input type="checkbox" checked={onlyChanges} onChange={event => setOnlyChanges(event.target.checked)} />只看变更</label>}
    </div>
    <div className="wb-cfg-tree" role="table" aria-label="配置字段">
      {visible.slice(0, 80).map(row => <div key={row.path} role="row" className={'wb-cfg-row is-' + row.change}>
        <span role="cell" className="wb-cfg-key" title={row.path}>{row.path ? row.path.split('.').map((part, index) => <React.Fragment key={index}>{index ? <>.<wbr /></> : null}{part}</React.Fragment>) : '(根)'}</span>
        <span role="cell" className="wb-cfg-val">{row.value}{row.change === 'changed' && <small> ← v{previous?.version}: {row.old}</small>}{row.change === 'removed' && <small> v{previous?.version}: {row.old}</small>}</span>
      </div>)}
      {visible.length > 80 && <p className="wb-cfg-more">另有 {visible.length - 80} 个字段，见完整配置。</p>}
      {!visible.length && <p className="wb-cfg-more">没有变更字段。</p>}
    </div>
    <details><summary>查看映射与完整配置</summary>
      {mappings.length ? <ul>{mappings.map((m: Row, i: number) => <li key={i}>{m.destination_ip || '未知地址'} → {m.asset_id || '未知设备'} · {m.tag || '未知变量'} · {m.version || '无版本'}</li>)}</ul> : <p>此配置未声明分析设备映射。</p>}
      <pre>{JSON.stringify(profile, null, 2)}</pre>
    </details>
  </section>;
}
