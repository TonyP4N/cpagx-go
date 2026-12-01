import React, { useEffect, useState } from 'react';
import { LIMITS, Selection } from '../analysisModel';
import { ChangeLead, LEAD_ITEM_LIMIT, LeadGroup, OperationLead, ReviewLeads } from './signalsModel';
import { instantText, Pager } from './widgets';

/**
 * Review leads: the two record gaps that most often deserve an analyst's first look,
 * selected from every published record. They point at evidence; they are not verdicts.
 */
export function leadValue(raw: unknown) {
  // Exact shortest round-trip form: distinct published values must never render alike.
  if (typeof raw === 'number') return String(raw);
  if (raw === null || raw === undefined) return '未解码';
  return typeof raw === 'string' ? raw : JSON.stringify(raw);
}
const responseText: Record<string, string> = { success: '协议成功响应', error: '协议错误响应' };
const groupKey = (group: { asset_id?: string | null; tag?: string | null }) => JSON.stringify([group.asset_id ?? null, group.tag ?? null]);
const groupLabel = (group: LeadGroup) => group.tag ?? group.asset_id ?? '未映射';

function Groups({ groups, active, onChoose, label }: { groups: LeadGroup[]; active: string; onChoose: (key: string) => void; label: string }) {
  if (groups.length < 2 && !active) return null;
  return <div className="wb-lead-groups" role="group" aria-label={label}>
    <button type="button" aria-pressed={!active} onClick={() => onChoose('')}>全部</button>
    {groups.slice(0, 12).map(group => <button key={groupKey(group)} type="button" aria-pressed={active === groupKey(group)} onClick={() => onChoose(active === groupKey(group) ? '' : groupKey(group))}>{groupLabel(group)} <span className="wb-mono">×{group.count}</span></button>)}
  </div>;
}

function useLeadPage<T>(items: T[], resetKey: unknown) {
  const [page, setPage] = useState(0);
  useEffect(() => setPage(0), [resetKey]);
  return { page, setPage, rows: items.slice(page * LIMITS.page, (page + 1) * LIMITS.page) };
}

function OperationLeads({ part, mapped, selectionId, onInspect }: { part: ReviewLeads['expected_change_not_observed']; mapped: number; selectionId?: string; onInspect: (next: Selection) => void }) {
  const [group, setGroup] = useState('');
  const items = group ? part.items.filter(item => groupKey(item) === group) : part.items;
  const { page, setPage, rows } = useLeadPage(items, group + part.items.length);
  return <section className="wb-lead" aria-label="写入后未见预期变化">
    <header className="wb-lead-head">
      <h4>写入后未见预期变化</h4><span className="wb-lead-count wb-mono" aria-label={`${part.total} 条`}>{part.total}</span>
      <span className="wb-mono wb-lead-code">EXPECTED CHANGE NOT SEEN</span>
    </header>
    <p className="wb-lead-hint">已映射写入的时间窗内过程采样完整，但没有观测到变为预期值的变化。采样若本来就是该值，也会列在这里。</p>
    {!part.total && <p className="wb-lead-empty">{mapped ? `${mapped} 条已映射写入都没有出现这种情况。` : '本结果没有已映射写入，无法给出此类线索。请检查配置中的映射规则。'}</p>}
    <Groups groups={part.by_target} active={group} onChoose={setGroup} label="按目标标签筛选" />
    {rows.length > 0 && <ol className="wb-lead-list">{rows.map((item: OperationLead) => <li key={item.operation_id}>
      <button type="button" aria-pressed={selectionId === item.operation_id} className={selectionId === item.operation_id ? 'wb-selected-row' : undefined} onClick={() => onInspect({ kind: 'operation', id: item.operation_id })}>
        <span className="wb-lead-time">{instantText(item.interval?.[0])}</span>
        <span className="wb-lead-main"><b className="wb-mono">{item.tag_path ?? item.operation ?? '写入'}</b> = <b className="wb-mono">{leadValue(item.written_value)}</b><span className="wb-lead-arrow" aria-hidden="true">→</span>{item.tag ?? item.asset_id ?? '未映射标签'} 预期变为 <b className="wb-mono">{leadValue(item.expected_value)}</b>，窗口内未见该变化</span>
        <span className="wb-chip-row">
          <span className="wb-chip wb-chip-muted">{responseText[item.response_state ?? ''] ?? '无唯一协议响应'}</span>
          {item.counterevidence.includes('unexpected_change') && <span className="wb-chip wb-chip-warn"><i className="wb-led" aria-hidden="true" />窗口内有其他值的变化</span>}
          {item.unknown_reasons.length > 0 && <span className="wb-chip wb-chip-muted">未知 {item.unknown_reasons.length}</span>}
        </span>
        <span className="wb-lead-meta wb-mono">{item.source_endpoint ?? '?'} → {item.destination_endpoint ?? '?'}</span>
      </button>
    </li>)}</ol>}
    {items.length > LIMITS.page && <Pager page={page} count={items.length} change={setPage} />}
  </section>;
}

function ChangeLeads({ part, changes, selectionId, onInspect }: { part: ReviewLeads['change_without_mapped_operation']; changes: number; selectionId?: string; onInspect: (next: Selection) => void }) {
  const [group, setGroup] = useState('');
  const items = group ? part.items.filter(item => groupKey(item) === group) : part.items;
  const { page, setPage, rows } = useLeadPage(items, group + part.items.length);
  return <section className="wb-lead" aria-label="无对应写入的过程变化">
    <header className="wb-lead-head">
      <h4>无对应写入的过程变化</h4><span className="wb-lead-count wb-mono" aria-label={`${part.total} 条`}>{part.total}</span>
      <span className="wb-mono wb-lead-code">CHANGE WITHOUT MAPPED WRITE</span>
    </header>
    <p className="wb-lead-hint">过程采样中出现了变化，但没有任何已映射写入与它构成候选。</p>
    {!part.total && <p className="wb-lead-empty">{changes ? `${changes} 条过程变化都有已映射写入候选。` : '过程数据中没有观测到变化。'}</p>}
    <Groups groups={part.by_tag} active={group} onChoose={setGroup} label="按过程标签筛选" />
    {rows.length > 0 && <ol className="wb-lead-list">{rows.map((item: ChangeLead) => <li key={item.change_id}>
      <button type="button" aria-pressed={selectionId === item.change_id} className={selectionId === item.change_id ? 'wb-selected-row' : undefined} onClick={() => onInspect({ kind: 'change', id: item.change_id })}>
        <span className="wb-lead-time">{instantText(item.interval?.[0])}{item.interval?.[1] != null && item.interval[1] !== item.interval[0] ? ` 至 ${instantText(item.interval[1]).slice(11)}` : ''}</span>
        <span className="wb-lead-main">{item.tag ?? item.asset_id ?? '未知标签'} <b className="wb-mono">{leadValue(item.before)}</b><span className="wb-lead-arrow" aria-hidden="true">→</span><b className="wb-mono">{leadValue(item.after)}</b></span>
        <span className="wb-lead-meta wb-mono">{item.change_id}</span>
      </button>
    </li>)}</ol>}
    {items.length > LIMITS.page && <Pager page={page} count={items.length} change={setPage} />}
  </section>;
}

export function SignalsPanel({ leads, busy, error, selectionId, onInspect }: { leads: ReviewLeads | null; busy: boolean; error: string; selectionId?: string; onInspect: (next: Selection) => void }) {
  const [open, setOpen] = useState(true);
  useEffect(() => { try { if (window.localStorage.getItem('wb-leads-open') === 'false') setOpen(false); } catch { /* storage may be blocked */ } }, []);
  function toggle() { setOpen(current => { try { window.localStorage.setItem('wb-leads-open', String(!current)); } catch { /* ignore */ } return !current; }); }
  const missing = leads?.expected_change_not_observed, unlinked = leads?.change_without_mapped_operation;
  const clipped = Boolean(leads && ((missing && missing.returned < missing.total) || (unlinked && unlinked.returned < unlinked.total)));
  return <section className="wb-card wb-leads" aria-label="复核线索" aria-busy={busy}>
    <div className="wb-leads-head">
      <h3>复核线索</h3><span className="wb-mono wb-lead-code">REVIEW LEADS</span>
      {leads && <p className="wb-leads-scope">从全部 {leads.operations.total} 条网络操作（已映射写入 {leads.operations.mapped}）和 {leads.changes.total} 条过程变化中选出 · 写入未见变化 <b className="wb-mono">{missing?.total ?? 0}</b> · 无对应写入的变化 <b className="wb-mono">{unlinked?.total ?? 0}</b></p>}
      <button type="button" className="wb-leads-toggle" aria-expanded={open} onClick={toggle}>{open ? '收起' : '展开'}</button>
    </div>
    {open && <>
      {busy && !leads && <p className="wb-lead-empty" role="status">正在汇总全部记录…</p>}
      {error && <p className="wb-lead-empty" role="status">复核线索暂不可用：{error}。下方完整结果不受影响。</p>}
      {leads && missing && unlinked && <div className="wb-leads-grid">
        <OperationLeads part={missing} mapped={leads.operations.mapped} selectionId={selectionId} onInspect={onInspect} />
        <ChangeLeads part={unlinked} changes={leads.changes.total} selectionId={selectionId} onInspect={onInspect} />
      </div>}
      {clipped && <p className="wb-lead-hint">每类按时间最早列出至多 {LEAD_ITEM_LIMIT} 条；计数和分组覆盖全部记录。</p>}
      <p className="wb-leads-foot">线索只标出观测记录之间的缺口，点击条目在右侧查看原始证据。未见预期变化不证明写入无效，无对应写入也不证明存在未捕获的操作；两者都不是攻击或因果判定。</p>
    </>}
  </section>;
}
