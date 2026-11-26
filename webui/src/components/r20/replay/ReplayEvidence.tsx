import React from 'react';
import { Row, number, time } from '../historyModel';
import { RawRefs } from '../analysis/RawRefs';
import { SkeletonBlock, EmptyState } from '../PanelState';

function selectorLabel(selector: Row | null) {
  if (!selector) return '';
  if (selector.trigger) return '本次触发';
  if (selector.change) return '工艺变化 · ' + selector.change;
  if (selector.operation) return '网络操作 · ' + selector.operation;
  return '';
}

/** Inspector body for replay evidence. The region keeps exactly one <pre> with the full verified response. */
export function ReplayEvidence({ snapshot, selector, evidence, busy, onPage }: {
  snapshot: string; selector: Row | null; evidence: Row | null; busy: boolean; onPage: (offset: number) => void;
}) {
  const originals: Row[] = Array.isArray(evidence?.verified_original_evidence) ? evidence!.verified_original_evidence : [];
  const page = evidence?.evidence_page;
  return <div className="wb-replay-insp">
    {busy && <SkeletonBlock rows={3} label="正在核验该历史前缀中的原始记录…" />}
    {evidence && <section aria-label="历史原始证据" className="wb-card wb-hist-evidence space-y-3">
      <header className="wb-insp-head">
        <span className="wb-mono wb-faint">SNAPSHOT {snapshot} · PREFIX</span>
        <h3 className="font-semibold">快照 {snapshot} 的已核验原件</h3>
        {selectorLabel(selector) && <p className="wb-hist-target break-all" translate="no">{selectorLabel(selector)}</p>}
      </header>
      <dl className="wb-kv">
        <dt>修订</dt><dd className="tabular-nums">{number(evidence.revision)}</dd>
        <dt>到达时间</dt><dd>{time(evidence.available_at)}</dd>
        <dt>原件</dt><dd className="tabular-nums">本页 {number(originals.length)} 条{page ? ` / 共 ${number(page.total)} 条` : ''}</dd>
      </dl>
      <p className="text-sm">本页 {number(evidence.verified_original_evidence?.length)} 条；原件只解析至本快照到达前缀。</p>
      <RawRefs rows={originals} offset={page?.offset ?? 0} />
      {page?.has_more && <button type="button" className="wb-btn-quiet" onClick={() => onPage(page.offset + page.returned)}>下一页原始证据</button>}
      <h4 className="wb-json-label">完整核验响应</h4>
      <pre className="wb-json max-h-96 overflow-auto whitespace-pre-wrap break-all text-xs">{JSON.stringify(evidence, null, 2)}</pre>
      <p className="wb-insp-boundary">到达时间 ≠ 事件时间 ≠ 因果。原件核验只说明记录存在且未改动，不说明物理执行或攻击。</p>
    </section>}
    {!evidence && !busy && <EmptyState code="NO SELECTION" title="尚未选择事实">在左侧事实或中间桥接中选择一项，核对它在本快照前缀内的原件。</EmptyState>}
  </div>;
}
