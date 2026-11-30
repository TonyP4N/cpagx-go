/**
 * Analyst review leads (analyst-review-leads-1). Mirrors services/analysis/src/cpag_core/signals.py:
 * a selection of already published records, never a new fact or verdict.
 * Shared-observation results are summarized by the server over every record
 * (GET /api/v3/runs/{id}/signals); older JSON results already hold every record
 * in the browser, so they are summarized here.
 */
export type Row = Record<string, any>;
export type LeadGroup = { asset_id: string | null; tag: string | null; count: number };
export type OperationLead = {
  operation_id: string; interval: number[] | null; operation?: string; tag_path?: string; written_value?: unknown;
  source_endpoint?: string; destination_endpoint?: string; asset_id?: string; tag?: string; expected_value?: unknown;
  rule_ids: string[]; response_state?: string; window?: number[] | null; counterevidence: string[]; unknown_reasons: string[];
};
export type ChangeLead = { change_id: string; interval: number[] | null; time_range?: Row; asset_id?: string; tag?: string; before?: unknown; after?: unknown };
export type ReviewLeads = {
  version: string;
  synthetic?: boolean | null;
  limitations: string[];
  operations: { total: number; mapped: number; by_assessment: Record<string, number> };
  changes: { total: number };
  expected_change_not_observed: { total: number; returned: number; by_target: LeadGroup[]; items: OperationLead[] };
  change_without_mapped_operation: { total: number; returned: number; by_tag: LeadGroup[]; items: ChangeLead[] };
};

export const LEADS_VERSION = 'analyst-review-leads-1';
export const LEAD_ITEM_LIMIT = 200;
const NO_EFFECT = 'no_expected_change_observed';
const LIMITATIONS = ['selection_of_published_records_only', 'no_observed_change_does_not_prove_no_effect',
  'unlinked_change_does_not_prove_unseen_operation', 'no_causality_or_attack_asserted'];

function first(interval: unknown): number | null {
  return Array.isArray(interval) && typeof interval[0] === 'number' && Number.isFinite(interval[0]) ? interval[0] : null;
}
function order(a: { start: number | null; id: string }, b: { start: number | null; id: string }) {
  const x = a.start ?? Infinity, y = b.start ?? Infinity;
  return x - y || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}
function groups(keys: [string | null, string | null][]): LeadGroup[] {
  const counts = new Map<string, LeadGroup>();
  keys.forEach(([asset, tag]) => {
    const key = JSON.stringify([asset, tag]);
    const group = counts.get(key) ?? { asset_id: asset, tag, count: 0 };
    group.count++; counts.set(key, group);
  });
  const text = (value: string | null) => value ?? '';
  const compare = (x: string, y: string) => (x < y ? -1 : x > y ? 1 : 0);
  return Array.from(counts.values()).sort((a, b) => b.count - a.count || compare(text(a.asset_id), text(b.asset_id)) || compare(text(a.tag), text(b.tag)));
}

export function operationLead(op: Row): OperationLead {
  const mapping = op.mapping ?? {};
  return {
    operation_id: op.operation_id, interval: op.time?.interval ?? null, operation: op.operation, tag_path: op.tag_path, written_value: op.written_value,
    source_endpoint: op.source_endpoint, destination_endpoint: op.destination_endpoint, asset_id: mapping.asset_id, tag: mapping.tag,
    expected_value: mapping.expected_value, rule_ids: mapping.rule_ids ?? [], response_state: op.response?.state, window: op.window ?? null,
    counterevidence: Array.from(new Set<string>((op.counterevidence ?? []).map((item: Row) => item?.reason).filter(Boolean))).sort(),
    unknown_reasons: op.unknown_reasons ?? [],
  };
}
export function changeLead(change: Row): ChangeLead {
  const result = change.result ?? {};
  return { change_id: change.event_id, interval: result.interval ?? null, time_range: change.time_range, asset_id: result.asset_id, tag: result.tag, before: result.before, after: result.after };
}

/** Summarize an in-memory analysis document the same way the server does. */
export function deriveLeads(analysis: Row, limit = LEAD_ITEM_LIMIT): ReviewLeads {
  const operations: Row[] = Array.isArray(analysis?.operations) ? analysis.operations : [];
  const changes: Row[] = Array.isArray(analysis?.changes) ? analysis.changes : [];
  const byAssessment: Record<string, number> = {};
  let mapped = 0;
  const flagged: { row: Row; start: number | null; id: string }[] = [];
  operations.forEach(op => {
    const assessment = op.assessment || 'unknown';
    byAssessment[assessment] = (byAssessment[assessment] ?? 0) + 1;
    if (op.mapping?.status === 'matched') mapped++;
    if (assessment === NO_EFFECT) flagged.push({ row: op, start: first(op.time?.interval), id: String(op.operation_id) });
  });
  const orphanIds = new Set<string>(Array.isArray(analysis?.orphan_change_ids) ? analysis.orphan_change_ids : []);
  const unlinked = changes.filter(change => orphanIds.has(change.event_id)).map(change => ({ row: change, start: first(change.result?.interval), id: String(change.event_id) }));
  flagged.sort(order); unlinked.sort(order);
  const sortedAssessments = Object.fromEntries(Object.entries(byAssessment).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
  return {
    version: LEADS_VERSION, synthetic: typeof analysis?.synthetic === 'boolean' ? analysis.synthetic : null, limitations: LIMITATIONS,
    operations: { total: operations.length, mapped, by_assessment: sortedAssessments },
    changes: { total: changes.length },
    expected_change_not_observed: { total: flagged.length, returned: Math.min(limit, flagged.length), by_target: groups(flagged.map(e => [e.row.mapping?.asset_id ?? null, e.row.mapping?.tag ?? null])), items: flagged.slice(0, limit).map(e => operationLead(e.row)) },
    change_without_mapped_operation: { total: unlinked.length, returned: Math.min(limit, unlinked.length), by_tag: groups(unlinked.map(e => [e.row.result?.asset_id ?? null, e.row.result?.tag ?? null])), items: unlinked.slice(0, limit).map(e => changeLead(e.row)) },
  };
}

/** Accept a served summary only in the documented shape; anything else is shown as unavailable. */
export function validLeads(value: Row | null | undefined): value is ReviewLeads {
  const ok = (part: Row | undefined, list: string) => part && Number.isSafeInteger(part.total) && part.total >= 0 && Array.isArray(part.items)
    && part.items.length <= Math.min(part.total, LEAD_ITEM_LIMIT) && Array.isArray(part[list]);
  return Boolean(value && value.version === LEADS_VERSION && value.operations && Number.isSafeInteger(value.operations.total)
    && ok(value.expected_change_not_observed, 'by_target') && ok(value.change_without_mapped_operation, 'by_tag'));
}
