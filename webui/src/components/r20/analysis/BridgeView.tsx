import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Row } from '../analysisModel';
import { BridgeLink, BridgeMark, buildBridge, fmt, tickStep } from './bridgeModel';

const LEFT = 132, TOP = 30, NET_H = 60, TAG_H = 42, UNALIGNED_H = 36, BOTTOM = 12, GUTTER = 96;

const stateNames: Record<string, string> = { supported_candidate: '支持', counterevidence_present: '存在反证', ambiguous: '存疑', unknown: '未知' };

type Point = { x: number; y: number; mark: BridgeMark };
type Hover = { x: number; y: number; title: string; detail: string } | null;

const utc = (t: number, ms: boolean) => {
  const d = new Date(t * 1000), pad = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}${ms ? '.' + pad(d.getUTCMilliseconds(), 3) : ''}`;
};

function curve(link: { x0: number; y0: number; x1: number; y1: number }) {
  const dy = Math.max(18, (link.y1 - link.y0) * 0.55);
  return [link.x0, link.y0, link.x0, link.y0 + dy, link.x1, link.y1 - dy, link.x1, link.y1] as const;
}
function bezierAt(c: readonly number[], p: number) {
  const q = 1 - p;
  return [q * q * q * c[0] + 3 * q * q * p * c[2] + 3 * q * p * p * c[4] + p * p * p * c[6], q * q * q * c[1] + 3 * q * q * p * c[3] + 3 * q * p * p * c[5] + p * p * p * c[7]];
}

/**
 * Dual-source bridge: one shared time axis, the network lane on top, one lane per process tag below,
 * and candidate links drawn from the operation down to the change. Line pattern carries the state,
 * so the view still reads in greyscale. Candidate links are hypotheses, not causal claims.
 */
export function BridgeView({ nodes, edges, operations, changes, candidates, selectedIds, focusId, inspectNode, inspectCandidate }: {
  nodes: Row[]; edges: Row[]; operations: Row[]; changes: Row[]; candidates: Row[];
  selectedIds: Set<string>; focusId?: string;
  inspectNode: (node: Row) => void; inspectCandidate: (id: string) => void;
}) {
  const bridge = useMemo(() => buildBridge(nodes, edges, operations, changes, candidates), [nodes, edges, operations, changes, candidates]);
  const wrapper = useRef<HTMLDivElement>(null), canvas = useRef<HTMLCanvasElement>(null);
  const [width, setWidth] = useState(900), [theme, setTheme] = useState(0), [drawMs, setDrawMs] = useState(0);
  const [view, setView] = useState<[number, number] | null>(null), [hover, setHover] = useState<Hover>(null);
  const [progress, setProgress] = useState(1);
  const drag = useRef<{ x: number; domain: [number, number]; moved: boolean } | null>(null);

  useEffect(() => { if (!wrapper.current) return; const observer = new ResizeObserver(entries => setWidth(Math.max(320, Math.round(entries[0].contentRect.width)))); observer.observe(wrapper.current); return () => observer.disconnect(); }, []);
  useEffect(() => { const redraw = () => setTheme(value => value + 1); document.addEventListener('wb-theme-change', redraw); return () => document.removeEventListener('wb-theme-change', redraw); }, []);
  useEffect(() => { setView(null); }, [bridge.domain?.[0], bridge.domain?.[1]]);

  const domain = view ?? bridge.domain;
  const right = bridge.unaligned ? GUTTER : 16;
  const plot = Math.max(80, width - LEFT - right);
  const laneTop = useMemo(() => {
    const tops = new Map<string, number>(); let y = TOP;
    bridge.lanes.forEach(lane => { tops.set(lane.key, y); y += lane.kind === 'network' ? NET_H : lane.kind === 'tag' ? TAG_H : UNALIGNED_H; });
    return { tops, height: y + BOTTOM };
  }, [bridge.lanes]);
  const x = (t: number) => domain ? LEFT + (t - domain[0]) / Math.max(1e-9, domain[1] - domain[0]) * plot : LEFT;

  // Mark positions. Process values come from the change trace; unaligned marks stack in the right gutter.
  const points = useMemo(() => {
    const out = new Map<string, Point>(), gutterCount = new Map<string, number>();
    const valueY = (lane: string, value: number | null) => {
      const top = laneTop.tops.get(lane) ?? TOP, trace = bridge.traces.get(lane);
      if (!trace?.numeric || value === null) return top + TAG_H / 2;
      const span = trace.max - trace.min || 1;
      return top + TAG_H - 9 - (value - trace.min) / span * (TAG_H - 18);
    };
    bridge.marks.forEach(mark => {
      const top = laneTop.tops.get(mark.lane) ?? TOP;
      if (mark.t === null) {
        const n = gutterCount.get(mark.lane) ?? 0; gutterCount.set(mark.lane, n + 1);
        const rowHeight = mark.lane === 'network' ? NET_H : mark.lane === 'unaligned' ? UNALIGNED_H : TAG_H;
        const perRow = 6, rows = Math.max(1, Math.floor((rowHeight - 14) / 9));
        if (n >= perRow * rows) return;
        out.set(mark.id, { x: width - right + 14 + (n % perRow) * 11, y: top + 12 + Math.floor(n / perRow) * 9, mark });
        return;
      }
      if (mark.lane === 'network') out.set(mark.id, { x: x(mark.t), y: top + (mark.kind === 'response' ? NET_H * 0.74 : NET_H * 0.42), mark });
      else if (mark.kind === 'change') {
        const step = bridge.traces.get(mark.lane)?.steps.find(item => item.changeId === mark.id);
        out.set(mark.id, { x: x(mark.t), y: valueY(mark.lane, step?.after ?? null), mark });
      } else out.set(mark.id, { x: x(mark.t), y: top + TAG_H - 5, mark });
    });
    return out;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bridge, laneTop, domain?.[0], domain?.[1], width, right]);

  const anySelected = selectedIds.size > 0;
  const linkSelected = (link: BridgeLink) => selectedIds.has(link.id) || (selectedIds.has(link.from.id) && selectedIds.has(link.to.id));

  // Link draw-in when a candidate becomes the focus (about 400ms; instant under reduced motion).
  useEffect(() => {
    if (!focusId || !bridge.links.some(link => link.id === focusId)) { setProgress(1); return; }
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) { setProgress(1); return; }
    let frame = 0; const start = performance.now();
    const step = (now: number) => { const p = Math.min(1, (now - start) / 400); setProgress(1 - Math.pow(1 - p, 3)); if (p < 1) frame = requestAnimationFrame(step); };
    setProgress(0); frame = requestAnimationFrame(step);
    return () => cancelAnimationFrame(frame);
  }, [focusId, bridge.links]);

  // Keep the focused candidate on screen when it is selected from a list.
  useEffect(() => {
    if (!focusId || !domain) return;
    const link = bridge.links.find(item => item.id === focusId); if (!link) return;
    const lo = Math.min(link.from.t!, link.to.t!, link.window?.[0] ?? Infinity), hi = Math.max(link.from.t!, link.to.t!, link.window?.[1] ?? -Infinity);
    if (lo >= domain[0] && hi <= domain[1]) return;
    const span = domain[1] - domain[0], mid = (lo + hi) / 2;
    setView(span >= hi - lo ? [mid - span / 2, mid + span / 2] : [lo - (hi - lo) * 0.1, hi + (hi - lo) * 0.1]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusId]);

  useEffect(() => {
    const started = performance.now(), target = canvas.current; if (!target) return;
    const height = laneTop.height, ratio = Math.min(window.devicePixelRatio || 1, 2);
    target.width = width * ratio; target.height = height * ratio;
    const g = target.getContext('2d'); if (!g) return;
    g.setTransform(ratio, 0, 0, ratio, 0, 0); g.clearRect(0, 0, width, height);
    const host = target.parentElement ?? target, css = getComputedStyle(host);
    const token = (name: string, fallback: string) => css.getPropertyValue(name).trim() || fallback;
    const c = {
      ink: token('--ink', '#E7E9EC'), muted: token('--ink-muted', '#9BA2AC'), faint: token('--ink-faint', '#5E6570'), line: token('--line', '#22262C'), band: token('--surface-raised', '#171A1E'), canvas: token('--canvas', '#0B0C0E'),
      net: token('--net', '#8397B5'), proc: token('--change', '#AEB6C0'), sample: token('--sample', '#5E6570'), accent: token('--select', '#FF5A1F'),
      ok: token('--healthy', '#46C28A'), bad: token('--critical', '#F0555A'), amb: token('--warning', '#D2A94A'), unk: token('--unknown', '#7C838D'),
      mono: token('--font-mono', 'monospace'), sans: token('--font-sans', 'sans-serif'),
    };
    // Lane bands and labels.
    bridge.lanes.forEach((lane, index) => {
      const top = laneTop.tops.get(lane.key)!, h = lane.kind === 'network' ? NET_H : lane.kind === 'tag' ? TAG_H : UNALIGNED_H;
      if (index % 2 === 1) { g.fillStyle = c.band; g.globalAlpha = 0.55; g.fillRect(0, top, width, h); g.globalAlpha = 1; }
      g.strokeStyle = c.line; g.lineWidth = 1; g.beginPath(); g.moveTo(0, top + 0.5); g.lineTo(width, top + 0.5); g.stroke();
      g.fillStyle = lane.kind === 'network' ? c.net : lane.kind === 'unaligned' ? c.faint : c.ink;
      g.font = `500 11px ${c.mono}`; g.textBaseline = 'alphabetic';
      g.fillText(lane.label.length > 15 ? lane.label.slice(0, 14) + '…' : lane.label, 12, top + 18);
      if (lane.detail) { g.fillStyle = c.faint; g.font = `10px ${c.sans}`; g.fillText(lane.detail.length > 18 ? lane.detail.slice(0, 17) + '…' : lane.detail, 12, top + 32); }
      const trace = bridge.traces.get(lane.key);
      if (trace?.numeric) { g.fillStyle = c.faint; g.font = `9.5px ${c.mono}`; g.textAlign = 'right'; g.fillText(fmt(trace.max), LEFT - 8, top + 13); g.fillText(fmt(trace.min), LEFT - 8, top + h - 6); g.textAlign = 'left'; }
    });
    g.strokeStyle = c.line; g.beginPath(); g.moveTo(LEFT - 0.5, TOP); g.lineTo(LEFT - 0.5, height - BOTTOM); g.stroke();
    if (bridge.unaligned) {
      g.beginPath(); g.moveTo(width - right + 0.5, 0); g.lineTo(width - right + 0.5, height - BOTTOM); g.stroke();
      g.fillStyle = c.faint; g.font = `500 10px ${c.mono}`; g.fillText(`未对齐 ${bridge.unaligned}`, width - right + 10, 18);
    }
    if (!domain) { setDrawMs(Number((performance.now() - started).toFixed(2))); return; }
    // Time axis and grid.
    const span = domain[1] - domain[0], step = tickStep(span, Math.max(3, Math.floor(plot / 110))), ms = step < 1;
    g.save(); g.beginPath(); g.rect(LEFT, 0, plot, height); g.clip();
    g.font = `10px ${c.mono}`; g.fillStyle = c.faint; g.strokeStyle = c.line;
    for (let t = Math.ceil(domain[0] / step) * step; t <= domain[1]; t += step) {
      const px = Math.round(x(t)) + 0.5;
      g.globalAlpha = 0.6; g.beginPath(); g.moveTo(px, TOP); g.lineTo(px, height - BOTTOM); g.stroke(); g.globalAlpha = 1;
      g.beginPath(); g.moveTo(px, TOP - 5); g.lineTo(px, TOP); g.stroke();
      g.fillText(utc(t, ms), px + 3, TOP - 9);
    }
    g.fillStyle = c.faint; g.fillText('UTC', LEFT + plot - 24, 11);
    // Association windows of selected candidates.
    bridge.links.filter(linkSelected).forEach(link => {
      if (!link.window) return;
      const x0 = x(link.window[0]), x1 = x(link.window[1]);
      g.fillStyle = c.accent; g.globalAlpha = 0.09; g.fillRect(x0, TOP, Math.max(1, x1 - x0), height - TOP - BOTTOM); g.globalAlpha = 0.6;
      g.strokeStyle = c.accent; g.setLineDash([3, 3]); g.beginPath(); g.moveTo(x0 + 0.5, TOP); g.lineTo(x0 + 0.5, height - BOTTOM); g.moveTo(x1 - 0.5, TOP); g.lineTo(x1 - 0.5, height - BOTTOM); g.stroke(); g.setLineDash([]); g.globalAlpha = 1;
      g.fillStyle = c.accent; g.font = `10px ${c.mono}`; g.fillText('关联窗口', x0 + 4, height - BOTTOM - 4);
    });
    // Process step traces built from change events: solid transitions, dashed holds (not observed between changes).
    bridge.traces.forEach((trace, lane) => {
      if (!trace.numeric) return;
      const top = laneTop.tops.get(lane)!, spanV = trace.max - trace.min || 1;
      const y = (value: number | null) => value === null ? top + TAG_H / 2 : top + TAG_H - 9 - (value - trace.min) / spanV * (TAG_H - 18);
      g.strokeStyle = c.proc; g.lineWidth = 1.2;
      trace.steps.forEach((step, index) => {
        g.globalAlpha = anySelected && !selectedIds.has(step.changeId) ? 0.35 : 0.9;
        g.beginPath(); g.moveTo(x(step.t0), y(step.before)); g.lineTo(x(step.t1), y(step.after)); g.stroke();
        const next = trace.steps[index + 1];
        if (next) { g.globalAlpha = 0.35; g.setLineDash([2, 3]); g.beginPath(); g.moveTo(x(step.t1), y(step.after)); g.lineTo(x(next.t0), y(step.after)); if (next.before !== null && next.before !== step.after) g.lineTo(x(next.t0), y(next.before)); g.stroke(); g.setLineDash([]); }
      });
      g.globalAlpha = 1;
    });
    // Candidate links, styled by state. Dense views fade unselected links so structure stays readable.
    const visibleLinks = bridge.links.length, dense = visibleLinks > 300;
    const density = visibleLinks <= 120 ? 0.8 : Math.max(0.1, 0.8 * Math.sqrt(120 / visibleLinks));
    const drawLink = (link: BridgeLink, selected: boolean) => {
      const a = points.get(link.from.id), b = points.get(link.to.id); if (!a || !b) return;
      const cv = curve({ x0: a.x, y0: a.y + 5, x1: b.x, y1: b.y - 4 });
      const portion = selected && link.id === focusId ? progress : 1;
      const path = () => {
        g.beginPath(); g.moveTo(cv[0], cv[1]);
        if (portion >= 1) g.bezierCurveTo(cv[2], cv[3], cv[4], cv[5], cv[6], cv[7]);
        else for (let i = 1; i <= 24; i++) { const [px, py] = bezierAt(cv, portion * i / 24); g.lineTo(px, py); }
      };
      const colour = selected ? c.accent : link.state === 'supported_candidate' ? c.ok : link.state === 'counterevidence_present' ? c.bad : link.state === 'ambiguous' ? c.amb : c.unk;
      g.globalAlpha = selected ? 1 : anySelected ? Math.min(0.16, density) : density;
      g.strokeStyle = colour; g.lineWidth = selected ? 1.8 : dense ? 0.8 : 1.15; g.setLineDash([]);
      if (link.state === 'counterevidence_present') g.setLineDash([6, 4]);
      else if (link.state === 'unknown' || !stateNames[link.state]) g.setLineDash([1.5, 3]);
      if (link.state === 'ambiguous' && (selected || !dense)) { g.lineWidth = selected ? 4.6 : 3.6; path(); g.stroke(); g.globalAlpha = 1; g.strokeStyle = c.canvas; g.lineWidth = selected ? 1.8 : 1.4; path(); g.stroke(); }
      else { path(); g.stroke(); }
      g.setLineDash([]); g.globalAlpha = 1;
    };
    bridge.links.forEach(link => { if (!linkSelected(link)) drawLink(link, false); });
    bridge.links.forEach(link => { if (linkSelected(link)) drawLink(link, true); });
    g.restore();
    // Marks (gutter marks are drawn outside the clip).
    points.forEach(({ x: px, y: py, mark }) => {
      const selected = selectedIds.has(mark.id), dim = anySelected && !selected;
      g.globalAlpha = dim ? 0.3 : 1;
      if (mark.kind === 'write') { g.fillStyle = selected ? c.accent : c.net; g.fillRect(px - 3.5, py - 3.5, 7, 7); }
      else if (mark.kind === 'read') { g.strokeStyle = selected ? c.accent : c.net; g.globalAlpha = dim ? 0.2 : 0.55; g.lineWidth = 1; g.beginPath(); g.moveTo(px + 0.5, py - 6); g.lineTo(px + 0.5, py + 6); g.stroke(); }
      else if (mark.kind === 'response') { g.strokeStyle = selected ? c.accent : c.net; g.lineWidth = 1; g.globalAlpha = dim ? 0.2 : 0.6; g.beginPath(); g.moveTo(px - 3, py); g.lineTo(px + 3, py); g.moveTo(px + 0.5, py - 3); g.lineTo(px + 0.5, py + 3); g.stroke(); }
      else if (mark.kind === 'change') {
        const orphan = bridge.orphanChangeIds.has(mark.id);
        g.lineWidth = 1.3; g.strokeStyle = selected ? c.accent : c.proc; g.fillStyle = selected ? c.accent : c.proc;
        g.beginPath(); g.arc(px, py, selected ? 4.5 : 3.6, 0, Math.PI * 2);
        if (orphan) { g.setLineDash([2, 2]); g.fillStyle = c.canvas; g.fill(); g.stroke(); g.setLineDash([]); } else g.fill();
      } else if (mark.kind === 'sample') { g.strokeStyle = selected ? c.accent : c.sample; g.lineWidth = 1; g.beginPath(); g.moveTo(px + 0.5, py - 3); g.lineTo(px + 0.5, py + 1); g.stroke(); }
      else { g.fillStyle = selected ? c.accent : c.faint; g.beginPath(); g.arc(px, py, 2, 0, Math.PI * 2); g.fill(); }
      g.globalAlpha = 1;
    });
    // Label the selected operation and change.
    g.font = `500 10.5px ${c.mono}`;
    points.forEach(({ x: px, y: py, mark }) => {
      if (!selectedIds.has(mark.id) || mark.t === null || (mark.kind !== 'write' && mark.kind !== 'read' && mark.kind !== 'change')) return;
      const text = mark.label.length > 34 ? mark.label.slice(0, 33) + '…' : mark.label, w = g.measureText(text).width + 10;
      const lx = Math.min(Math.max(LEFT + 2, px - w / 2), LEFT + plot - w), ly = mark.lane === 'network' ? py - 22 : py + 9;
      g.fillStyle = c.canvas; g.globalAlpha = 0.92; g.fillRect(lx, ly, w, 15); g.globalAlpha = 1;
      g.strokeStyle = c.accent; g.lineWidth = 1; g.strokeRect(lx + 0.5, ly + 0.5, w - 1, 14);
      g.fillStyle = c.ink; g.fillText(text, lx + 5, ly + 11);
    });
    setDrawMs(Number((performance.now() - started).toFixed(2)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bridge, points, laneTop, width, selectedIds, focusId, progress, theme, domain?.[0], domain?.[1], right]);

  function nearest(px: number, py: number): { node?: Row; candidate?: string; hover?: Hover } {
    let best: Point | undefined, distance = 100;
    points.forEach(point => { const d = (point.x - px) ** 2 + (point.y - py) ** 2; if (d < distance) { distance = d; best = point; } });
    if (best) {
      const mark = best.mark;
      return { node: mark.node, hover: { x: best.x, y: best.y, title: mark.label, detail: mark.t === null ? '没有已发布的对齐时间' : utc(mark.t, true) + ' UTC' } };
    }
    let link: BridgeLink | undefined; distance = 100;
    bridge.links.forEach(item => {
      const a = points.get(item.from.id), b = points.get(item.to.id); if (!a || !b) return;
      const [mx, my] = bezierAt(curve({ x0: a.x, y0: a.y + 5, x1: b.x, y1: b.y - 4 }), 0.5);
      const d = (mx - px) ** 2 + (my - py) ** 2; if (d < distance) { distance = d; link = item; }
    });
    if (link) {
      const a = points.get(link.from.id)!, b = points.get(link.to.id)!;
      const [mx, my] = bezierAt(curve({ x0: a.x, y0: a.y + 5, x1: b.x, y1: b.y - 4 }), 0.5);
      return { candidate: link.id, hover: { x: mx, y: my, title: `候选 · ${stateNames[link.state] ?? link.state}`, detail: `${link.from.label} → ${link.to.label}` } };
    }
    return {};
  }
  // Native, non-passive wheel listener: React's onWheel is passive, so it cannot stop the page from scrolling.
  const wheel = useRef<(event: WheelEvent) => void>(() => undefined);
  wheel.current = event => {
    if (!(event.ctrlKey || event.metaKey) || !domain) return;
    event.preventDefault();
    const rect = canvas.current!.getBoundingClientRect(), px = event.clientX - rect.left;
    zoom(event.deltaY > 0 ? 1.25 : 0.8, domain[0] + (px - LEFT) / plot * (domain[1] - domain[0]));
  };
  useEffect(() => {
    const target = canvas.current; if (!target) return;
    const listener = (event: WheelEvent) => wheel.current(event);
    target.addEventListener('wheel', listener, { passive: false });
    return () => target.removeEventListener('wheel', listener);
  }, []);
  function local(event: React.PointerEvent) {
    const rect = canvas.current!.getBoundingClientRect();
    return [event.clientX - rect.left, event.clientY - rect.top];
  }
  function zoom(factor: number, center?: number) {
    if (!domain || !bridge.domain) return;
    const full = bridge.domain[1] - bridge.domain[0], span = Math.min(full, Math.max(full / 4000, 0.002, (domain[1] - domain[0]) * factor));
    const mid = center ?? (domain[0] + domain[1]) / 2, ratio = (mid - domain[0]) / (domain[1] - domain[0]);
    let lo = mid - span * ratio, hi = lo + span;
    if (lo < bridge.domain[0]) { lo = bridge.domain[0]; hi = lo + span; }
    if (hi > bridge.domain[1]) { hi = bridge.domain[1]; lo = hi - span; }
    setView(span >= full ? null : [lo, hi]);
  }
  const zoomed = Boolean(view);
  const legend = <p className="wb-bridge-legend" aria-label="图例">
    <span><svg width="22" height="8" aria-hidden="true"><line x1="0" y1="4" x2="22" y2="4" className="is-ok" /></svg>支持</span>
    <span><svg width="22" height="8" aria-hidden="true"><line x1="0" y1="4" x2="22" y2="4" strokeDasharray="6 4" className="is-bad" /></svg>存在反证</span>
    <span><svg width="22" height="8" aria-hidden="true"><line x1="0" y1="4" x2="22" y2="4" className="is-amb is-double" /><line x1="0" y1="4" x2="22" y2="4" className="is-gap" /></svg>存疑</span>
    <span><svg width="22" height="8" aria-hidden="true"><line x1="0" y1="4" x2="22" y2="4" strokeDasharray="1.5 3" className="is-unk" /></svg>未知</span>
    <span><svg width="10" height="10" aria-hidden="true"><rect x="1.5" y="1.5" width="7" height="7" className="is-net" /></svg>写操作</span>
    <span><svg width="10" height="10" aria-hidden="true"><circle cx="5" cy="5" r="3.6" className="is-proc" /></svg>过程变化</span>
    <span><svg width="10" height="10" aria-hidden="true"><circle cx="5" cy="5" r="3.6" strokeDasharray="2 2" className="is-orphan" /></svg>未关联变化</span>
  </p>;
  return <div className="wb-bridge" ref={wrapper} data-testid="analysis-graph" data-view="bridge" data-nodes={nodes.length} data-edges={edges.length} data-draw-ms={drawMs} data-links-drawn={bridge.links.length}>
    <div className="wb-bridge-bar">
      {legend}
      <div className="wb-bridge-zoom" role="group" aria-label="时间缩放">
        <button type="button" onClick={() => zoom(0.5)} disabled={!domain}>放大</button>
        <button type="button" onClick={() => zoom(2)} disabled={!zoomed}>缩小</button>
        <button type="button" onClick={() => setView(null)} disabled={!zoomed}>适应全部</button>
      </div>
    </div>
    <div className="wb-bridge-well">
      <canvas ref={canvas} style={{ width, height: laneTop.height, display: 'block', touchAction: 'pan-y', cursor: drag.current?.moved ? 'grabbing' : hover ? 'pointer' : 'default' }}
        role="img" aria-label={`双源桥接视图：${bridge.lanes.length} 条通道，${bridge.marks.length - bridge.unaligned} 个已对齐记录，${bridge.links.length} 条候选连线；${bridge.unaligned} 个记录没有已发布的对齐时间。可通过下方节点列表或候选列表用键盘选择。`}
        onPointerDown={event => { if (!domain) return; drag.current = { x: event.clientX, domain, moved: false }; (event.target as HTMLElement).setPointerCapture?.(event.pointerId); }}
        onPointerMove={event => {
          const state = drag.current;
          if (state && domain) {
            const dx = event.clientX - state.x;
            if (Math.abs(dx) > 3 && view) { state.moved = true; const shift = -dx / plot * (state.domain[1] - state.domain[0]); const full = bridge.domain!; let lo = state.domain[0] + shift, hi = state.domain[1] + shift; if (lo < full[0]) { hi += full[0] - lo; lo = full[0]; } if (hi > full[1]) { lo -= hi - full[1]; hi = full[1]; } setView([lo, hi]); setHover(null); return; }
          }
          const [px, py] = local(event); setHover(nearest(px, py).hover ?? null);
        }}
        onPointerUp={event => {
          const state = drag.current; drag.current = null;
          if (state?.moved) return;
          const [px, py] = local(event), hit = nearest(px, py);
          if (hit.node) inspectNode(hit.node); else if (hit.candidate) inspectCandidate(hit.candidate);
        }}
        onPointerLeave={() => setHover(null)} />
      {hover && <div className="wb-bridge-tip" style={{ left: Math.min(hover.x + 12, width - 240), top: hover.y + 12 }} aria-hidden="true"><b>{hover.title}</b><span>{hover.detail}</span></div>}
    </div>
    <p className="wb-bridge-note">
      {bridge.domain ? `时间轴只使用分析结果发布的对齐时间。过程通道由已发布的变化事件构成，虚线段表示两次变化之间没有观测。` : '当前范围内没有带对齐时间的记录。'}
      {bridge.links.length > 300 && ` 当前有 ${bridge.links.length} 条连线，未选中的连线已淡化；可缩放时间轴、按标签或状态筛选，或选中一项查看其关联。`}
      {bridge.unplacedLinks > 0 && ` ${bridge.unplacedLinks} 条候选连线的一端缺少对齐时间或不在当前图内，未画出。`}
      {zoomed && ' 拖动可平移，⌘/Ctrl + 滚轮缩放。'}
      {!zoomed && bridge.domain && ' ⌘/Ctrl + 滚轮可缩放。'}
    </p>
  </div>;
}
