import React, { useState } from 'react';
import { Row, Selection, stateOf } from '../analysisModel';
import { control, JsonDetails, timeText } from './widgets';

const kindLabel: Record<Selection['kind'], string> = { operation: '网络操作', change: '过程变化', candidate: '候选', node: '节点' };

const stateNames: Record<string, string> = { supported_candidate: '支持', counterevidence_present: '存在反证', ambiguous: '存疑', unknown: '未知', expected_change_observed: '观测到预期变化', no_expected_change_observed: '未见预期变化' };
function stateLabel(state: string) { return stateNames[state] ?? state; }
function stateTone(state: string) { return state === 'supported_candidate' || state === 'expected_change_observed' ? 'ok' : state === 'counterevidence_present' || state === 'no_expected_change_observed' ? 'bad' : state === 'ambiguous' ? 'amb' : 'unk'; }

export function shortHash(value: string) {
  return value.length > 16 ? value.slice(0, 8) + '…' + value.slice(-4) : value;
}

function brief(item: unknown) {
  if (typeof item === 'string' || typeof item === 'number') return String(item);
  if (item && typeof item === 'object') {
    const row = item as Row;
    return String(row.reason ?? row.id ?? row.kind ?? row.tag ?? row.source ?? row.summary ?? '见完整记录');
  }
  return String(item ?? '');
}

export function humanPairs(row: Row): [string, string][] {
  const pairs: [string, string][] = [];
  const ref = row.source_ref ?? {};
  if (ref.raw_time != null) pairs.push(['原始时间', String(ref.raw_time)]);
  if (ref.source_slot) pairs.push(['来源槽', String(ref.source_slot)]);
  if (ref.frame_number != null) pairs.push(['帧', String(ref.frame_number)]);
  if (ref.record_number != null) pairs.push(['记录', String(ref.record_number)]);
  if (ref.column) pairs.push(['列', String(ref.column)]);
  const body = row.original ?? row.record ?? row.values ?? row.fields;
  if (body?.quality?.includes('protocol_semantics_unsupported')) pairs.push(['协议含义', '未解析；不据原始字节推断执行效果']);
  if (body?.ticks_per_second != null) pairs.push(['时钟刻度/秒', String(body.ticks_per_second)]);
  if (body && typeof body === 'object' && !Array.isArray(body)) {
    Object.entries(body).slice(0, 8).forEach(([key, value]) => {
      if (value == null || typeof value === 'object') return;
      pairs.push([key, String(value)]);
    });
  }
  return pairs;
}

export function EvidenceInspector({ selection, selected, evidence, evidenceBusy, onInspect, onClear }: {
  selection: Selection | null;
  selected: Row | undefined;
  evidence: Row | null;
  evidenceBusy: boolean;
  onInspect: (next: Selection, offset?: number) => void;
  onClear: () => void;
}) {
  const [place, setPlace] = useState<'summary' | 'evidence' | 'tech'>('summary');
  const [hashNote, setHashNote] = useState('');
  async function copyHash(sha: string) {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('clipboard_unavailable');
      await navigator.clipboard.writeText(sha);
      setHashNote('已复制文件哈希。');
    } catch {
      setHashNote('无法写入剪贴板。请展开完整记录复制哈希。');
    }
  }
  function focusPlace(next: 'summary' | 'evidence' | 'tech') {
    setPlace(next);
    const id = next === 'summary' ? 'wb-inspector-summary' : next === 'evidence' ? 'wb-inspector-evidence' : 'wb-inspector-tech';
    window.setTimeout(() => document.getElementById(id)?.scrollIntoView({ block: 'nearest' }), 0);
  }
  const reasons: string[] = selected?.unknown_reasons ?? [];
  const support = selected?.support ?? [];
  const counter = selected?.counterevidence ?? [];
  return <>
    <section className="wb-card wb-inspector space-y-3" aria-label="联动原始证据" aria-busy={evidenceBusy}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold">选中项与原始证据</h3>
      </div>
      {!selection && <div className="wb-empty" key="empty"><p>在图、时间线或候选中点选一项</p><p>选择图节点、时间线记录或候选，查看其原始证据。</p></div>}
      {selection && <div key={selection.id} className="wb-fade space-y-3">
        <div className="wb-tabs" aria-label="证据阅读">
          <button type="button" className={control} aria-current={place === 'summary' ? 'true' : undefined} onClick={() => focusPlace('summary')}>概要</button>
          <button type="button" className={control} aria-current={place === 'evidence' ? 'true' : undefined} onClick={() => focusPlace('evidence')}>证据</button>
          <button type="button" className={control} aria-current={place === 'tech' ? 'true' : undefined} aria-expanded={place === 'tech'} onClick={() => focusPlace('tech')}>技术</button>
        </div>
        <p className="break-all font-mono text-xs">{selection.kind} · {selection.id}</p>
        <div id="wb-inspector-summary" className="wb-insp-summary">
          <div className="wb-insp-head">
            <span className="wb-chip">{kindLabel[selection.kind]}</span>
            {selected && <span className={'wb-chip wb-state-chip is-' + stateTone(stateOf(selected))}><i className="wb-led" aria-hidden="true" />{stateLabel(stateOf(selected))}<span className="wb-mono">{stateOf(selected)}</span></span>}
          </div>
          {selected && <>
            <dl className="wb-kv">
              <dt>状态</dt><dd>{stateOf(selected)}</dd>
              <dt>时间</dt><dd>{timeText(selected)}</dd>
              <dt>规则</dt><dd>{selected.rule_id ?? selected.mapping?.rule_ids?.join('、') ?? '不适用'} / {selected.rule_version ?? selected.mapping?.config_version ?? '未知版本'}</dd>
              {(selected.mapping?.asset_id || selected.result?.asset_id) && <><dt>资产</dt><dd>{selected.mapping?.asset_id ?? selected.result?.asset_id}</dd></>}
              {(selected.destination_endpoint || selected.source_endpoint) && <><dt>端点</dt><dd>{[selected.source_endpoint, selected.destination_endpoint].filter(Boolean).join(' → ')}</dd></>}
              {(selected.mapping?.tag || selected.result?.tag || selected.operation) && <><dt>标签</dt><dd>{selected.operation ?? selected.mapping?.tag ?? selected.result?.tag}</dd></>}
              {selected.result && (selected.result.before !== undefined || selected.result.after !== undefined) && <><dt>变化</dt><dd className="wb-mono">{String(selected.result.before ?? '?')} → {String(selected.result.after ?? '?')}</dd></>}
              {Array.isArray(selected.window) && selected.window.length === 2 && <><dt>关联窗口</dt><dd className="wb-mono">{timeText({ interval: selected.window })}</dd></>}
            </dl>
            <div className="wb-ledger" aria-label="支持、反证与未知">
              <section className="wb-ledger-col is-support" aria-label="支持">
                <h4><span className="wb-ledger-glyph" aria-hidden="true">+</span>支持 <span className="wb-mono">{support.length}</span></h4>
                {support.length ? <ul>{support.slice(0, 8).map((item: unknown, index: number) => <li key={index}>{brief(item)}</li>)}</ul> : <p>没有记录支持条目。</p>}
                {support.length > 8 && <p>另有 {support.length - 8} 项，见完整记录。</p>}
              </section>
              <section className="wb-ledger-col is-counter" aria-label="反证">
                <h4><span className="wb-ledger-glyph" aria-hidden="true">−</span>反证 <span className="wb-mono">{counter.length}</span></h4>
                {counter.length ? <ul>{counter.slice(0, 8).map((item: unknown, index: number) => <li key={index}>{brief(item)}</li>)}</ul> : <p>没有记录反证。没有反证不等于已证实。</p>}
                {counter.length > 8 && <p>另有 {counter.length - 8} 项，见完整记录。</p>}
              </section>
              <section className="wb-ledger-col is-unknown" aria-label="未知">
                <h4><span className="wb-ledger-glyph" aria-hidden="true">?</span>未知原因：<span className="wb-mono">{reasons.length}</span> 项</h4>
                {reasons.length ? <ul>{reasons.slice(0, 8).map(reason => <li key={reason} className="wb-mono">{reason}</li>)}</ul> : <p>没有记录未知原因；完整依据见下方原始记录。</p>}
              </section>
            </div>
          </>}
          <div className="wb-insp-actions">
            {selected?.candidate_id && <>
              <button className={control} type="button" onClick={() => onInspect({ kind: 'operation', id: selected.operation_id })}>查看关联网络操作</button>
              <button className={control} type="button" onClick={() => onInspect({ kind: 'change', id: selected.change_id })}>查看关联过程变化</button>
            </>}
            <button className={control} type="button" onClick={onClear}>清除选择</button>
          </div>
          {selected && <JsonDetails value={selected} label="完整观测、支持、反证与未知原因" />}
          {selection.kind === 'node' && <p className="wb-insp-note">当前已读取范围没有关联的操作或变化。上方记录包含来源引用；尚未核验其原始内容，请使用完整分页核查定位相关操作。</p>}
        </div>
        <div id="wb-inspector-evidence" className="space-y-2">
          {evidenceBusy && <p role="status" className="text-sm">正在核验原始记录…</p>}
          {evidence && <>
            <p className="text-sm" aria-live="polite">已核验原始记录：本页 {evidence.verified_original_evidence?.length ?? 0} 条{evidence.evidence_page ? ` / 共 ${evidence.evidence_page.total} 条` : ''}</p>
            {hashNote && <p role="status" className="text-xs">{hashNote}</p>}
            <div className="wb-raw-list">{(evidence.verified_original_evidence ?? []).slice(0, 25).map((row: Row, index: number) => {
              const sha = row.source_ref?.file_sha256 as string | undefined;
              const pairs = humanPairs(row);
              const ref = row.source_ref ?? {};
              return <article className="wb-raw" key={index}>
                <header className="wb-raw-head">
                  <span className="wb-mono wb-raw-slot">{ref.source_slot ?? (ref.frame_number != null ? 'NETWORK' : ref.record_number != null ? 'PROCESS' : 'SOURCE')}</span>
                  {ref.frame_number != null && <span className="wb-mono">帧 {ref.frame_number}</span>}
                  {ref.record_number != null && <span className="wb-mono">记录 {ref.record_number}</span>}
                  {ref.column && <span className="wb-mono">列 {ref.column}</span>}
                </header>
                <p className="wb-raw-file">{sha ? <><span>SHA-256</span><code title={sha}>{shortHash(sha)}</code><button type="button" className="wb-raw-copy" onClick={() => void copyHash(sha)}>复制文件哈希</button></> : <span>来源文件槽：{ref.source_slot ?? '未提供'}</span>}</p>
                {!!pairs.length && <dl className="wb-kv">{pairs.map(([key, value]) => <React.Fragment key={key}><dt>{key}</dt><dd className="break-all">{value}</dd></React.Fragment>)}</dl>}
                <JsonDetails value={row} label={`原始记录 ${(evidence.evidence_page?.offset ?? 0) + index + 1}`} />
              </article>;
            })}</div>
            {evidence.evidence_page && <div className="flex flex-wrap gap-2"><button className={control} type="button" disabled={!evidence.evidence_page.offset} onClick={() => onInspect(selection, Math.max(0, evidence.evidence_page.offset - 25))}>上一页原始证据</button><button className={control} type="button" disabled={!evidence.evidence_page.has_more} onClick={() => onInspect(selection, evidence.evidence_page.offset + evidence.evidence_page.returned)}>下一页原始证据</button></div>}
            {!evidence.evidence_page && (evidence.verified_original_evidence?.length ?? 0) > 25 && <p className="text-sm text-slate-600">旧接口返回超过 25 条原始记录，此处展示前 25 条；完整核查请使用核查入口。</p>}
          </>}
        </div>
        <p className="wb-insp-boundary">候选是带支持、反证与未知的假设：协议响应不证明物理成功，时间接近不证明因果，不构成攻击结论。</p>
        {place === 'tech' && <div id="wb-inspector-tech">
          {evidence ? <JsonDetails value={{ selection: evidence.selection, time_configuration: evidence.time_configuration, source_ranges: evidence.source_ranges, quality: evidence.quality, config_version: evidence.config_version, config_fingerprint: evidence.config_fingerprint, limitations: evidence.limitations }} label="时间依据、配置版本与质量说明" /> : <p className="text-sm text-slate-500">选择带原始记录的操作、变化或候选后，可查看时间依据与配置指纹。</p>}
        </div>}
      </div>}
    </section>
  </>;
}
