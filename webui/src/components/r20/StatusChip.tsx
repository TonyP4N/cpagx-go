import React, { useEffect, useRef, useState } from 'react';

const active = new Set(['queued', 'running', 'claimed', 'compute_registered', 'awaiting_publication', 'source_verification']);

export function tone(state: string) {
  if (state === 'succeeded') return 'ok';
  if (state === 'failed') return 'danger';
  if (state === 'cancelling') return 'warn';
  if (state === 'queued') return 'queued';
  if (active.has(state)) return 'active';
  return 'muted';
}

/** Indicator light plus stage text. Succeeded means the software run finished, not a physical or attack result. */
export function StatusChip({ state, label }: { state: string; label: string }) {
  // A state change pulses the light once (no toast), so live polling stays calm but changes are noticed.
  const previous = useRef(state);
  const [changed, setChanged] = useState(false);
  useEffect(() => {
    if (previous.current === state) return;
    previous.current = state;
    setChanged(true);
    const timer = window.setTimeout(() => setChanged(false), 1300);
    return () => window.clearTimeout(timer);
  }, [state]);
  return <span className={`wb-chip wb-chip-${tone(state)}${changed ? ' is-changed' : ''}`}><i className="wb-led" aria-hidden="true" />{label}</span>;
}
