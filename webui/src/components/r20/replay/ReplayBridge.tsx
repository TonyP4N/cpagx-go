import React, { useEffect, useMemo, useState } from 'react';
import { Row } from '../historyModel';
import { relatedSelection } from '../analysisModel';
import { BridgeView } from '../analysis/BridgeView';
import { PanelError, SkeletonBlock } from '../PanelState';

export type SnapshotGraph = { nodes: Row[]; edges: Row[]; operations: Row[]; changes: Row[]; candidates: Row[]; totals: Record<string, number> };
export const SNAPSHOT_CAPS: Record<string, number> = { nodes: 200, edges: 600, operations: 100, changes: 100, candidates: 100 };

/**
 * Bridge view of one replay snapshot: only records that had arrived by that snapshot are drawn.
 * Evidence reads go through the replay evidence endpoint, which accepts an operation or a change.
 */
export function ReplayBridge({ snapshot, load, selectedId, onInspect }: {
  snapshot: string; load: (signal: AbortSignal) => Promise<SnapshotGraph>; selectedId?: string;
  onInspect: (selector: Row) => void;
}) {
  const [graph, setGraph] = useState<SnapshotGraph | null>(null), [error, setError] = useState(''), [retry, setRetry] = useState(0);
  useEffect(() => {
    const controller = new AbortController(); setGraph(null); setError('');
    load(controller.signal).then(value => { if (!controller.signal.aborted) setGraph(value); })
      .catch(reason => { if (!controller.signal.aborted) setError((reason as Error).message); });
    return () => controller.abort();
  }, [snapshot, retry]); // eslint-disable-line react-hooks/exhaustive-deps
  const selectedIds = useMemo(() => new Set(selectedId ? [selectedId] : []), [selectedId]);
  const clipped = graph ? (Object.keys(SNAPSHOT_CAPS)).some(key => (graph as Row)[key].length < graph.totals[key]) : false;
  function inspectNode(node: Row) {
    if (!graph) return;
    const next = relatedSelection(node, graph.operations, graph.changes);
    if (next.kind === 'operation') onInspect({ operation: next.id });
    else if (next.kind === 'change') onInspect({ change: next.id });
  }
  function inspectCandidate(id: string) {
    const candidate = graph?.candidates.find(row => String(row.candidate_id) === id) ?? graph?.edges.find(row => String(row.claim_id ?? row.id) === id);
    const operation = candidate?.operation_id ?? candidate?.source;
    if (operation) onInspect({ operation: String(operation) });
  }
  return <section className="wb-card wb-graph-card wb-replay-stage" aria-label="快照桥接视图">
    <div className="wb-stage-head">
      <h3 className="font-semibold">快照 {snapshot} 的双源桥接</h3>
      <p className="text-xs tabular-nums">{graph ? `节点 ${graph.nodes.length} / ${graph.totals.nodes} · 连线 ${graph.edges.length} / ${graph.totals.edges}` : '读取中'}</p>
    </div>
    <p className="wb-clip">只绘制该快照之前已到达的记录；后续到达不参与。{clipped ? '当前为局部视图，超出读取上限的记录未绘制。' : ''}点击候选连线会核查其网络操作原件。</p>
    {error && <PanelError message={error} detail="快照桥接未能读取；左侧事实与上方时刻不受影响。" onRetry={() => setRetry(value => value + 1)} retryLabel="重新读取桥接" />}
    {!graph && !error && <SkeletonBlock shape="canvas" label="正在读取该快照的图与分析…" />}
    {graph && (graph.nodes.length
      ? <BridgeView nodes={graph.nodes} edges={graph.edges} operations={graph.operations} changes={graph.changes} candidates={graph.candidates} selectedIds={selectedIds} inspectNode={inspectNode} inspectCandidate={inspectCandidate} />
      : <div className="wb-empty-state"><span className="wb-empty-code wb-mono" aria-hidden="true">PREFIX 0</span><h4 className="wb-empty-title">该时刻尚无已到达的观测</h4><div className="wb-empty-body">向后拖动时间轴，查看记录到达后的桥接。</div></div>)}
  </section>;
}
