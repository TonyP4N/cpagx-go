import React, { useEffect, useRef, useState } from 'react';
import { Row } from '../historyModel';

/**
 * Arrival-order scrubber. The axis is snapshot number (arrival order), not event time: snapshots are
 * spaced evenly because arrival order is all the history publishes for every snapshot.
 * Revision markers sit at the snapshot where each immutable revision landed.
 */
export function ReplayScrubber({ total, selected, revisions, revisionTotal, busy, onChoose }: {
  total: number; selected: number; revisions: Row[] | null; revisionTotal: number; busy: boolean; onChoose: (value: number) => void;
}) {
  const [value, setValue] = useState(selected);
  const timer = useRef<number>();
  useEffect(() => { setValue(selected); }, [selected]);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  const max = Math.max(0, total - 1);
  const at = (n: number) => max ? (n / max) * 100 : 0;
  function preview(next: number) {
    setValue(next);
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => onChoose(next), 280);
  }
  function commit() { window.clearTimeout(timer.current); if (value !== selected) onChoose(value); }
  const markers = (revisions ?? []).filter(row => Number.isInteger(row.new_snapshot_number) && row.new_snapshot_number <= max);
  const ticks = max <= 40 ? Array.from({ length: max + 1 }, (_, n) => n) : [0, Math.round(max / 4), Math.round(max / 2), Math.round(max * 3 / 4), max];
  return <div className="wb-scrub" data-busy={busy ? 'true' : undefined}>
    <div className="wb-scrub-head">
      <span className="wb-mono wb-faint">ARRIVAL ORDER</span>
      <span className="wb-scrub-now tabular-nums">快照 <b>{value}</b> / {max}</span>
      <span className="wb-scrub-legend"><i className="wb-scrub-rev-key" aria-hidden="true" />修订落点{revisions && revisionTotal > markers.length ? `（标出前 ${markers.length} / ${revisionTotal} 个）` : ''}</span>
    </div>
    <div className="wb-scrub-track" style={{ ['--pos' as string]: at(value) + '%' }}>
      <div className="wb-scrub-rail" aria-hidden="true"><i className="wb-scrub-fill" /></div>
      <div className="wb-scrub-marks" aria-hidden="true">
        {ticks.map(n => <span key={'t' + n} className="wb-scrub-tick" style={{ left: at(n) + '%' }} />)}
        {markers.map(row => <span key={row.revision_id ?? row.revision_number} className={'wb-scrub-rev' + (row.new_snapshot_number === value ? ' is-here' : '')} style={{ left: at(row.new_snapshot_number) + '%' }} title={`修订 ${row.revision_number} → 快照 ${row.new_snapshot_number}`} />)}
      </div>
      <input type="range" className="wb-scrub-input" min={0} max={max} step={1} value={value} disabled={!total}
        aria-label="按到达顺序拖动快照" aria-valuetext={`快照 ${value} / ${max}`}
        onChange={event => preview(Number(event.target.value))} onPointerUp={commit} onKeyUp={event => { if (event.key === 'Enter') commit(); }} />
    </div>
    <div className="wb-scrub-scale wb-mono" aria-hidden="true"><span>0</span><span>{max}</span></div>
  </div>;
}
