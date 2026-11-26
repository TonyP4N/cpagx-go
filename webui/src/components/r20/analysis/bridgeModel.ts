/**
 * Layout model for the dual-source bridge view. Pure functions only.
 *
 * Honesty rules:
 * - Marks are placed only by times the analysis itself published (operation time, change interval,
 *   response time, candidate window). Raw capture timestamps in evidence_refs are not aligned and are never used.
 * - A process sample gets a time only when a published change names it as its before/after sample.
 * - Anything without a published time is kept and counted in the "unaligned" gutter, never dropped.
 * - Process lanes are step lines built from published change events; values between changes are not observed.
 */
import { intervalOf, Row, stateOf } from '../analysisModel';

export type MarkKind = 'write' | 'read' | 'response' | 'change' | 'sample' | 'other';
export type BridgeMark = { id: string; node: Row; lane: string; t: number | null; kind: MarkKind; label: string; tag?: string };
export type BridgeLane = { key: string; label: string; detail?: string; kind: 'network' | 'tag' | 'unaligned' };
export type TraceStep = { changeId: string; t0: number; t1: number; before: number | null; after: number | null };
export type BridgeTrace = { lane: string; steps: TraceStep[]; min: number; max: number; numeric: boolean };
export type BridgeLink = { id: string; edge: Row; from: BridgeMark; to: BridgeMark; state: string; window: [number, number] | null };
export type Bridge = {
  lanes: BridgeLane[];
  marks: BridgeMark[];
  links: BridgeLink[];
  traces: Map<string, BridgeTrace>;
  orphanChangeIds: Set<string>;
  unaligned: number;
  unplacedLinks: number;
  domain: [number, number] | null;
};

const NETWORK = 'network';
const UNALIGNED = 'unaligned';
const num = (value: unknown) => typeof value === 'number' && Number.isFinite(value) ? value : null;
const laneKey = (asset: unknown, tag: unknown) => 'tag:' + String(asset ?? '?') + '/' + String(tag ?? '?');

export function linkState(edge: Row, candidate?: Row) {
  return String(edge.candidate_state ?? (candidate ? stateOf(candidate) : 'unknown'));
}

export function buildBridge(nodes: Row[], edges: Row[], operations: Row[], changes: Row[], candidates: Row[]): Bridge {
  const operationById = new Map<string, Row>(), responseOwner = new Map<string, Row>();
  operations.forEach(row => { operationById.set(String(row.operation_id), row); if (row.response?.event_id) responseOwner.set(String(row.response.event_id), row); });
  const changeById = new Map<string, Row>(changes.map(row => [String(row.event_id), row]));
  const sampleTime = new Map<string, { t: number; lane: string; tag: string }>();
  changes.forEach(row => {
    const interval = intervalOf(row), lane = laneKey(row.result?.asset_id, row.result?.tag), tag = String(row.result?.tag ?? '?');
    if (!interval) return;
    if (row.result?.before_event_id) sampleTime.set(String(row.result.before_event_id), { t: interval[0], lane, tag });
    if (row.result?.after_event_id) sampleTime.set(String(row.result.after_event_id), { t: interval[1], lane, tag });
  });
  const candidateById = new Map<string, Row>(candidates.map(row => [String(row.candidate_id), row]));

  const marks: BridgeMark[] = [];
  const laneInfo = new Map<string, BridgeLane>();
  laneInfo.set(NETWORK, { key: NETWORK, label: 'NETWORK', detail: '网络操作与响应', kind: 'network' });
  for (const node of nodes) {
    const id = String(node.event_id ?? node.id);
    const operation = operationById.get(id), owner = responseOwner.get(id), change = changeById.get(id);
    if (operation) {
      const interval = intervalOf(operation);
      const write = /write|set|force/i.test(String(operation.operation ?? ''));
      marks.push({ id, node, lane: NETWORK, t: interval ? interval[0] : null, kind: write ? 'write' : 'read', tag: operation.mapping?.tag, label: `${operation.operation ?? '操作'} · ${operation.mapping?.tag ?? operation.destination_endpoint ?? ''}`.trim() });
    } else if (owner) {
      const interval = owner.response?.time?.interval;
      const t = Array.isArray(interval) && Number.isFinite(interval[0]) ? interval[0] : null;
      marks.push({ id, node, lane: NETWORK, t, kind: 'response', label: `响应 · ${owner.response?.state ?? '未知'}` });
    } else if (change) {
      // The interval start belongs to the before sample (exclusive); the after value is first observed at
      // the interval end, so the change mark sits there, on the trace, never ahead of what was observed.
      const interval = intervalOf(change), lane = laneKey(change.result?.asset_id, change.result?.tag);
      if (!laneInfo.has(lane)) laneInfo.set(lane, { key: lane, label: String(change.result?.tag ?? '未知标签'), detail: change.result?.asset_id ? String(change.result.asset_id) : undefined, kind: 'tag' });
      marks.push({ id, node, lane, t: interval ? interval[1] : null, kind: 'change', tag: change.result?.tag, label: `变化 · ${change.result?.tag ?? ''} ${fmt(change.result?.before)} → ${fmt(change.result?.after)}` });
    } else if (node.kind === 'process') {
      const known = sampleTime.get(id);
      if (known && !laneInfo.has(known.lane)) laneInfo.set(known.lane, { key: known.lane, label: known.tag, kind: 'tag' });
      marks.push({ id, node, lane: known ? known.lane : UNALIGNED, t: known ? known.t : null, kind: 'sample', tag: known?.tag, label: `采样 · ${known?.tag ?? columnOf(node) ?? id.slice(0, 12)}` });
    } else {
      marks.push({ id, node, lane: node.kind === 'network' ? NETWORK : UNALIGNED, t: null, kind: 'other', label: `${node.kind ?? '节点'} · ${id.slice(0, 16)}` });
    }
  }
  if (marks.some(mark => mark.lane === UNALIGNED)) laneInfo.set(UNALIGNED, { key: UNALIGNED, label: '未对齐', detail: '无已发布时间的记录', kind: 'unaligned' });

  // Step traces from the change events that are on screen.
  const traces = new Map<string, BridgeTrace>();
  for (const mark of marks) {
    if (mark.kind !== 'change' || mark.t === null) continue;
    const change = changeById.get(mark.id)!, interval = intervalOf(change)!;
    const trace = traces.get(mark.lane) ?? { lane: mark.lane, steps: [], min: Infinity, max: -Infinity, numeric: true };
    const before = num(change.result?.before), after = num(change.result?.after);
    if (before === null && after === null) trace.numeric = false;
    [before, after].forEach(value => { if (value !== null) { trace.min = Math.min(trace.min, value); trace.max = Math.max(trace.max, value); } });
    trace.steps.push({ changeId: mark.id, t0: interval[0], t1: interval[1], before, after });
    traces.set(mark.lane, trace);
  }
  traces.forEach(trace => { trace.steps.sort((a, b) => a.t0 - b.t0); if (!Number.isFinite(trace.min)) trace.numeric = false; });

  const markById = new Map(marks.map(mark => [mark.id, mark]));
  const links: BridgeLink[] = [];
  let unplacedLinks = 0;
  const linkedChanges = new Set<string>();
  for (const edge of edges) {
    const from = markById.get(String(edge.source)), to = markById.get(String(edge.target));
    if (to) linkedChanges.add(to.id);
    if (!from || !to || from.t === null || to.t === null) { unplacedLinks++; continue; }
    const id = String(edge.claim_id ?? edge.id), candidate = candidateById.get(id);
    const window = Array.isArray(candidate?.window) && candidate!.window.length === 2 && candidate!.window.every(Number.isFinite) ? [candidate!.window[0], candidate!.window[1]] as [number, number] : null;
    links.push({ id, edge, from, to, state: linkState(edge, candidate), window });
  }
  const orphanChangeIds = new Set(marks.filter(mark => mark.kind === 'change' && !linkedChanges.has(mark.id)).map(mark => mark.id));

  const times: number[] = [];
  marks.forEach(mark => { if (mark.t !== null) times.push(mark.t); });
  traces.forEach(trace => trace.steps.forEach(step => times.push(step.t1)));
  links.forEach(link => { if (link.window) times.push(link.window[0], link.window[1]); });
  let domain: [number, number] | null = null;
  if (times.length) {
    const lo = Math.min(...times), hi = Math.max(...times), span = Math.max(hi - lo, 1);
    domain = [lo - span * 0.04, hi + span * 0.04];
  }

  const lanes = [laneInfo.get(NETWORK)!, ...Array.from(laneInfo.values()).filter(lane => lane.kind === 'tag').sort((a, b) => (a.detail ?? '').localeCompare(b.detail ?? '', undefined, { numeric: true }) || a.label.localeCompare(b.label, undefined, { numeric: true })), ...(laneInfo.has(UNALIGNED) ? [laneInfo.get(UNALIGNED)!] : [])];
  return { lanes, marks, links, traces, orphanChangeIds, unaligned: marks.filter(mark => mark.t === null).length, unplacedLinks, domain };
}

function columnOf(node: Row) {
  const ref = Array.isArray(node.evidence_refs) ? node.evidence_refs.find((item: Row) => item?.column) : null;
  return ref?.column ? String(ref.column) : null;
}

export function fmt(value: unknown) {
  if (typeof value === 'number') return Number.isInteger(value) ? String(value) : value.toFixed(Math.abs(value) < 10 ? 2 : 1);
  return value == null ? '?' : String(value);
}

/** Readable tick step for a span in seconds. */
export function tickStep(span: number, target = 8) {
  const steps = [0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 43200, 86400];
  const raw = span / target;
  return steps.find(step => step >= raw) ?? 86400 * Math.ceil(raw / 86400);
}
