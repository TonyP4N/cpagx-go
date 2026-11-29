import React, { useCallback, useEffect, useRef, useState } from 'react';
import { HistoryProps, Row, historicalBacklog, historySelection, normalizeRevisions, number, request, sharedPath, snapshotCount, time, visibleBacklog, writeHistorySelection } from './historyModel';
import { AnalysisBoard } from './analysis/AnalysisBoard';
import { DataNatureBar } from './analysis/widgets';
import { EmptyState, PanelError, SkeletonBlock } from './PanelState';
import { ReplayScrubber } from './replay/ReplayScrubber';
import { ReplayBridge, SNAPSHOT_CAPS, SnapshotGraph } from './replay/ReplayBridge';
import { ReplayEvidence } from './replay/ReplayEvidence';

const labels: Row = { operations: '网络操作', changes: '工艺变化', candidates: '候选与反证' };
function eventTimeLabel(snapshot: Row) {
  const refs = Array.isArray(snapshot.trigger?.evidence_refs) ? snapshot.trigger.evidence_refs : [];
  const ref = refs.find((item: Row) => item && (item.event_time || item.raw_time));
  const raw = snapshot.trigger?.event_time ?? snapshot.event_time ?? ref?.event_time ?? ref?.raw_time;
  if (typeof raw !== 'string' || !raw.trim()) return '未提供';
  return Number.isFinite(Date.parse(raw)) ? time(raw) : raw.trim() + '（来源原始时间）';
}
const statuses: Row = { pending_response: '等待响应', warming_up: '预热中', wait_process: '等待工艺窗口', closed: '窗口已关闭', normal: '当前条件满足', ambiguous: '存在歧义', unknown: '证据不足', counterevidence_present: '存在反证', late: '允许范围内迟到', too_late: '超出迟到范围，已排除', input_exhausted: '输入耗尽', clock_advanced: '时钟推进', accepted: '记录到达' };
/** Tone only marks the state family; it is not a verdict. */
function tone(status: unknown) {
  const value = String(status ?? '');
  if (value === 'counterevidence_present' || value === 'too_late') return 'bad';
  if (value === 'ambiguous' || value === 'late' || value === 'pending_response' || value === 'wait_process' || value === 'warming_up') return 'amb';
  if (value === 'normal' || value === 'expected_change_observed' || value === 'supported_candidate') return 'ok';
  return 'unk';
}
function StatusChip({ status }: { status: unknown }) {
  return <span className={'wb-chip wb-state-chip is-' + tone(status)}><i className="wb-led" aria-hidden="true" />{statuses[String(status)] ?? String(status ?? '未提供')}<span className="wb-mono">{String(status ?? '')}</span></span>;
}

export default function Replay({ runId, datasetId, onError }: HistoryProps) {
  const [result, setResult] = useState<Row | null>(null), [snapshot, setSnapshot] = useState<Row | null>(null);
  const [selected, setSelected] = useState('0'), [draft, setDraft] = useState('0'), [kind, setKind] = useState('operations');
  const [page, setPage] = useState<Row | null>(null), [offset, setOffset] = useState(0), [revisions, setRevisions] = useState<Row | null>(null), [revisionOffset, setRevisionOffset] = useState(0);
  const [markers, setMarkers] = useState<Row | null>(null);
  const [backlog, setBacklog] = useState<Row | null>(null), [evidence, setEvidence] = useState<Row | null>(null), [evidenceSelector, setEvidenceSelector] = useState<Row | null>(null);
  const [evidenceBusy, setEvidenceBusy] = useState(false);
  const [busy, setBusy] = useState(false), [error, setError] = useState(''), [refresh, setRefresh] = useState(0);
  const epoch = useRef(0), evidenceEpoch = useRef(0), report = useRef(onError); report.current = onError;
  const base = `/runs/${encodeURIComponent(runId)}`, shared = result?.storage_format === 'shared-observation-dag-6';
  const fail = (reason: unknown) => { const message = (reason as Error).message; epoch.current++; evidenceEpoch.current++; setSnapshot(null); setPage(null); setEvidence(null); setEvidenceBusy(false); setBacklog(null); setRevisions(null); setResult(null); setBusy(false); setEvidenceBusy(false); setError(message); report.current(message); };
  useEffect(() => {
    const controller = new AbortController(); setResult(null); setSnapshot(null); setEvidence(null); setEvidenceBusy(false); setPage(null); setRevisions(null); setMarkers(null); setSelected('0'); setDraft('0'); setOffset(0); setRevisionOffset(0); setError('');
    if (!runId) return;
    request(base + '/result', controller.signal).then(value => { if (controller.signal.aborted) return; const saved = historySelection(location.search, 'snapshot', runId, datasetId); const chosen = saved && Number(saved) < snapshotCount(value) ? saved : '0'; setSelected(chosen); setDraft(chosen); setResult(value); report.current(''); }).catch(reason => { if (!controller.signal.aborted) fail(reason); });
    return () => { controller.abort(); epoch.current++; evidenceEpoch.current++; };
  }, [runId, datasetId, refresh]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    const restore = () => { const value = historySelection(location.search, 'snapshot', runId, datasetId) || '0'; if (result && Number(value) < snapshotCount(result) && value !== selected) { clearSelection(); setSelected(value); setDraft(value); setOffset(0); } };
    window.addEventListener('popstate', restore); return () => window.removeEventListener('popstate', restore);
  }, [runId, datasetId, result, selected]);
  useEffect(() => {
    const ticket = ++epoch.current, controller = new AbortController(); evidenceEpoch.current++;
    setSnapshot(null); setPage(null); setEvidence(null); setEvidenceBusy(false); setBacklog(null);
    if (!result) return;
    setError('');
    setBusy(true);
    (async () => {
      const read = (suffix: string) => request(base + suffix, controller.signal);
      let snap: Row, data: Row;
      if (shared) {
        const fields = ['snapshot_number', 'available_at', 'arrival_seq', 'revision_number', 'status', 'trigger', 'config_version'];
        const values = await Promise.all(fields.map(field => read(sharedPath('get', 'history/snapshots', [Number(selected), field]))));
        snap = Object.fromEntries(fields.map((field, index) => [field, values[index]]));
        data = await read(sharedPath('page', 'history/snapshots', [Number(selected), 'analysis', kind], offset));
        const first = await read(sharedPath('page', 'metrics.json', ['backlog', 'samples'], 0, 1));
        const sample = await historicalBacklog(first.total, snap, index => read(sharedPath('get', 'metrics.json', ['backlog', 'samples', index])));
        if (ticket === epoch.current) setBacklog(sample);
      } else {
        snap = await read(`/snapshots/${selected}`); snap = snap.data ?? snap;
        const all = snap.analysis?.[kind] ?? [];
        data = { items: all.slice(offset, offset + 10), offset, returned: Math.min(10, Math.max(0, all.length - offset)), total: all.length, has_more: offset + 10 < all.length };
        const metrics = await read('/artifacts/metrics.json/download');
        if (ticket === epoch.current) setBacklog(visibleBacklog(metrics.backlog?.samples ?? [], snap) ?? null);
      }
      if (ticket === epoch.current) { setSnapshot(snap); setPage(data); report.current(''); }
    })().catch(reason => { if (!controller.signal.aborted && ticket === epoch.current) { setSnapshot(null); setPage(null); setBacklog(null); fail(reason); } }).finally(() => { if (ticket === epoch.current) setBusy(false); });
    return () => { controller.abort(); };
  }, [result, selected, kind, offset]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    const controller = new AbortController(); setRevisions(null); if (!result) return;
    request(base + `/revisions?after=${revisionOffset}&limit=5`, controller.signal).then(value => { if (!controller.signal.aborted) setRevisions(normalizeRevisions(value)); }).catch(reason => { if (!controller.signal.aborted) fail(reason); });
    return () => controller.abort();
  }, [result, revisionOffset]); // eslint-disable-line react-hooks/exhaustive-deps
  // Scrubber markers: the first 100 revisions. A failure here only hides the markers.
  useEffect(() => {
    const controller = new AbortController(); setMarkers(null); if (!result) return;
    request(base + '/revisions?after=0&limit=100', controller.signal).then(value => { if (!controller.signal.aborted) setMarkers(normalizeRevisions(value)); }).catch(() => { if (!controller.signal.aborted) setMarkers({ items: [], total: 0, returned: 0, failed: true }); });
    return () => controller.abort();
  }, [result]); // eslint-disable-line react-hooks/exhaustive-deps
  const loadGraph = useCallback(async (signal: AbortSignal): Promise<SnapshotGraph> => {
    const kinds = ['nodes', 'edges', 'operations', 'changes', 'candidates'], totals: Record<string, number> = {};
    if (shared) {
      const output = await Promise.all(kinds.map(async (item, index) => {
        const items: Row[] = [], cap = SNAPSHOT_CAPS[item]; let total = 0;
        do {
          const value = await request(base + sharedPath('page', 'history/snapshots', [Number(selected), index < 2 ? 'graph' : 'analysis', item], items.length, Math.min(100, cap - items.length)), signal);
          if (!Array.isArray(value.items) || !Number.isSafeInteger(value.total) || (value.total > items.length && !value.items.length)) throw new Error('快照分页结果不完整，请重新读取。');
          total = value.total; items.push(...value.items);
        } while (items.length < Math.min(total, cap));
        totals[item] = total; return items;
      }));
      return { nodes: output[0], edges: output[1], operations: output[2], changes: output[3], candidates: output[4], totals };
    }
    const raw = await request(base + `/snapshots/${selected}`, signal), body = raw.data ?? raw.snapshot ?? raw;
    const lists = kinds.map((item, index) => { const rows = (index < 2 ? body.graph : body.analysis)?.[item]; const list = Array.isArray(rows) ? rows : []; totals[item] = list.length; return list.slice(0, SNAPSHOT_CAPS[item]); });
    return { nodes: lists[0], edges: lists[1], operations: lists[2], changes: lists[3], candidates: lists[4], totals };
  }, [base, shared, selected]);
  async function inspect(selector: Row, next = 0) {
    const ticket = epoch.current, query = ++evidenceEpoch.current; setEvidence(null); setEvidenceBusy(false); setEvidenceSelector(selector); setEvidenceBusy(true);
    const params = new URLSearchParams({ ...selector, ...(shared ? { action: 'evidence', snapshot: selected } : { revision: selected }), ref_offset: String(next), ref_limit: '10' });
    try { const value = await request(base + (shared ? '/shared-query?' : '/evidence?') + params); if (ticket === epoch.current && query === evidenceEpoch.current) { setEvidence(value); report.current(''); } }
    catch (reason) { if (ticket === epoch.current && query === evidenceEpoch.current) { setSnapshot(null); setPage(null); setBacklog(null); fail(reason); } }
    finally { if (ticket === epoch.current && query === evidenceEpoch.current) setEvidenceBusy(false); }
  }
  function clearSelection() { setEvidenceBusy(false); epoch.current++; evidenceEpoch.current++; setSnapshot(null); setPage(null); setBacklog(null); setEvidence(null); setEvidenceBusy(false); }
  useEffect(() => {
    const dismiss = () => { evidenceEpoch.current++; setEvidence(null); setEvidenceBusy(false); setEvidenceSelector(null); };
    document.addEventListener('wb-clear-selection', dismiss);
    return () => document.removeEventListener('wb-clear-selection', dismiss);
  }, []);
  function choose(value: string) { if (value !== selected) clearSelection(); setSelected(value); setDraft(value); setOffset(0); writeHistorySelection('snapshot', value, runId, datasetId); }
  const total = result ? snapshotCount(result) : 0;
  const selectedId = evidenceSelector?.operation ?? evidenceSelector?.change;
  const synthetic = result ? (result.manifest?.synthetic ?? result.synthetic ?? result.data?.analysis?.synthetic) === true : false;
  return <div className="wb-replay min-w-0">
    <header className="wb-page-toolbar"><h2>顺序回放</h2><p>按到达顺序查看历史证据。窗口关闭、响应成功和候选关联均不代表物理执行、因果或攻击确认。</p></header>
    {!runId ? <EmptyState code="NO RUN" title="先选择一个回放运行。">在任务中心选择以回放模式完成的运行；离线运行没有快照历史。</EmptyState> : <>
      <p className="wb-context-line wb-mono" translate="no">DATASET {datasetId} · RUN {runId}</p>
      {error && <PanelError message={error} detail="已清除受影响的可信视图。检查运行状态与权限后重新核验。" onRetry={() => setRefresh(v => v + 1)} />}
      {!result && !error && <SkeletonBlock rows={3} label="正在核验回放产物…" />}
      {result && <><DataNatureBar><p>{synthetic ? '合成软件验证；不代表真实工业数据验收。' : '来源适用性未验证；不代表真实工业数据验收。'}</p></DataNatureBar>
      <section className="wb-card wb-replay-deck" aria-label="回放控制">
        <div className="wb-replay-controls">
          <form onSubmit={event => { event.preventDefault(); if (/^\d+$/.test(draft) && Number(draft) < total) choose(String(Number(draft))); }} className="wb-replay-jump">
            <label>快照编号（0—{Math.max(0, total - 1)}）<input type="number" name="replay-snapshot" min="0" max={Math.max(0, total - 1)} required value={draft} onChange={event => setDraft(event.target.value)} /></label>
            <button type="submit" className="wb-primary">查看该时刻</button>
          </form>
          <div className="wb-replay-step" role="group" aria-label="逐步回放">
            <button type="button" className="wb-btn" disabled={Number(selected) <= 0 || busy} onClick={() => choose(String(Number(selected) - 1))}><span aria-hidden="true">◂ </span>上一步</button>
            <button type="button" className="wb-btn" disabled={Number(selected) + 1 >= total || busy} onClick={() => choose(String(Number(selected) + 1))}>下一步<span aria-hidden="true"> ▸</span></button>
          </div>
        </div>
        <ReplayScrubber total={total} selected={Number(selected)} revisions={markers?.items ?? null} revisionTotal={markers?.total ?? 0} busy={busy} onChoose={value => choose(String(value))} />
        <p className="wb-replay-note">快照包含每次到达或时钟推进；只有事实变化才增加修订号。时间轴按到达顺序等距排列，不是事件时间。{markers?.failed ? ' 修订落点暂不可用；修订列表仍可在下方查看。' : ''}</p>
        <section aria-label="不可变修订历史" className="wb-revisions">
          <h3 className="font-semibold">不可变修订</h3><p className="wb-replay-note">修订时间线来自完整历史，可点击跳转；选中时刻事实保持独立。</p>
          <ol className="wb-rev-list">{(revisions?.items ?? []).map((row: Row) => <li key={row.revision_id} className={String(row.new_snapshot_number) === selected ? 'is-here' : undefined}>
            <span className="wb-rev-dot" aria-hidden="true" />
            <button type="button" className="wb-rev-jump" onClick={() => choose(String(row.new_snapshot_number))}>修订 {row.revision_number} · {statuses[row.reason] ?? row.reason} · {time(row.available_at)}</button>
            <p className="wb-mono wb-faint">SNAP {row.old_snapshot_number} → {row.new_snapshot_number} · {row.trigger?.kind}</p>
            <details><summary>修订依据</summary><pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all text-xs">{JSON.stringify(row, null, 2)}</pre></details>
          </li>)}</ol>
          {revisions?.total === 0 && <p className="wb-empty">没有语义修订。</p>}
          <div className="wb-pager"><button type="button" className="wb-btn" disabled={!revisionOffset} onClick={() => setRevisionOffset(Math.max(0, revisionOffset - 5))}>上一页修订</button><button type="button" className="wb-btn" disabled={!revisions || revisionOffset + revisions.returned >= revisions.total} onClick={() => setRevisionOffset(revisionOffset + 5)}>下一页修订</button></div>
        </section>
      </section>
      {busy && <SkeletonBlock shape="tiles" rows={3} label="正在核验选中快照与原始到达前缀…" />}
      {snapshot && <><div className="wb-moment-row"><section aria-label="选中时刻" className="wb-snapshot-bar wb-card wb-fade">
        <div className="wb-snapshot-head">
          <span className="wb-mono wb-faint">SNAPSHOT</span>
          <h3 className="font-semibold">快照 {selected} · 修订 {number(snapshot.revision_number)}</h3>
          <StatusChip status={snapshot.status} />
        </div>
        <dl className="wb-kv wb-snapshot-fields wb-snapshot-row"><dt>快照编号</dt><dd>{selected}</dd><dt>修订号</dt><dd>{number(snapshot.revision_number)}</dd><dt>到达时间</dt><dd>{time(snapshot.available_at)}</dd><dt>事件时间</dt><dd>{eventTimeLabel(snapshot)}</dd><dt>到达序号</dt><dd>{number(snapshot.arrival_seq)}</dd></dl>
        <div className="wb-snapshot-foot"><p>该时刻只展示已经到达的记录；后续记录不参与此处判断。到达时间 ≠ 事件时间 ≠ 因果。</p><button type="button" className="wb-btn" onClick={() => void inspect({ trigger: 'true' })}>核查本次触发原件</button></div>
      </section>
      <section aria-label="选中时刻积压" className="wb-backlog">{[['UNPARSED', '未解析到达记录', backlog?.unparsed_records], ['WAITING', '等待前置条件的操作', backlog?.prerequisite_waiting_operations ?? backlog?.waiting_operations], ['OPEN', '仍开放窗口的操作', backlog?.open_window_operations]].map(([code, label, value]) => <div key={label} className="wb-card wb-metric"><p className="wb-metric-label"><span className="wb-mono">{code}</span>{label}</p><p className={'wb-metric-value tabular-nums' + (typeof value === 'number' ? '' : ' is-missing')}>{number(value)}</p></div>)}<p className="wb-replay-note">积压取不晚于该时刻、到达序号的最近采样；不计未来计划记录。初始快照没有采样时显示未提供。</p></section></div>
      <AnalysisBoard inspectorKey={evidenceSelector ? selected + JSON.stringify(evidenceSelector) : undefined} timelineLabel="事实" candidates={null}
        timeline={<section className="wb-hist-facts" aria-label="历史事实">
          <div className="wb-hist-facts-head">
            <label className="wb-hist-kind">查看内容<select value={kind} onChange={event => { clearSelection(); setKind(event.target.value); setOffset(0); }}>{Object.entries(labels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label>
            <p className="tabular-nums">本页 {number(page?.returned)} 项 / 该时刻共 {number(page?.total)} 项</p>
          </div>
          {page?.items?.length === 0 && <p className="wb-empty-panel">该时刻尚无此类事实。</p>}
          {(page?.items ?? []).map((row: Row, index: number) => {
            const id = row.operation_id ?? row.event_id ?? row.candidate_id, status = row.replay?.status ?? row.assessment ?? row.state;
            const active = selectedId && (selectedId === row.operation_id || selectedId === row.event_id);
            return <article key={id ?? index} className={'wb-fact' + (active ? ' wb-selected' : '')}>
              <div className="wb-fact-head"><h4>{row.operation ?? row.result?.tag ?? row.state ?? labels[kind]}</h4><StatusChip status={status} /></div>
              <p className="wb-fact-id wb-mono" translate="no">{id}</p>
              <dl className="wb-fact-kv"><dt>响应</dt><dd>{row.response?.state ?? '不适用'}</dd><dt>等待</dt><dd>{row.replay?.waiting_for?.join('、') || '无已声明等待'}</dd><dt>窗口</dt><dd>{row.replay?.closed === true ? '已关闭' : row.replay ? '开放' : '不适用'}</dd></dl>
              <p className="wb-fact-unknown">未知原因：{row.unknown_reasons?.join('、') || '无已声明原因'}</p>
              {(row.operation_id || (kind === 'changes' && row.event_id)) && <button type="button" className="wb-btn" onClick={() => void inspect(kind === 'changes' ? { change: row.event_id } : { operation: row.operation_id })}>查看支持、反证与原始记录</button>}
              <details><summary>完整事实与证据引用</summary><pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-all text-xs">{JSON.stringify(row, null, 2)}</pre></details>
            </article>;
          })}
          <div className="wb-pager"><button type="button" className="wb-btn" disabled={!offset || busy} onClick={() => setOffset(Math.max(0, offset - 10))}>上一页事实</button><button type="button" className="wb-btn" disabled={!page?.has_more || busy} onClick={() => setOffset(offset + 10)}>下一页事实</button></div>
        </section>}
        stage={<ReplayBridge snapshot={selected} load={loadGraph} selectedId={selectedId} onInspect={selector => void inspect(selector)} />}
        inspector={<ReplayEvidence snapshot={selected} selector={evidenceSelector} evidence={evidence} busy={evidenceBusy} onPage={next => void inspect(evidenceSelector!, next)} />} />
      </>}
    </>}
    </>}
  </div>;
}
