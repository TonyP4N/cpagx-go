import React, { useEffect, useRef, useState } from 'react';

export type Attempt = { attempt?: number; claimed_at?: string; exited_at?: string | null; location?: string; publication_state?: string };
export type PipelineRun = {
  id: string;
  state: string;
  attempt?: number;
  created_at?: string;
  last_error?: string;
  network_file_ids?: string[];
  attempt_history?: Attempt[];
  progress?: { phase?: string; max_attempts?: number };
};

const STAGES = [
  { key: 'queued', label: '排队' },
  { key: 'claimed', label: '领取' },
  { key: 'compute', label: '计算' },
  { key: 'exited', label: '退出' },
  { key: 'verify', label: '核验' },
  { key: 'published', label: '发布' },
];

function clock(value?: string | null) {
  if (!value) return '';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleTimeString('zh-CN', { hour12: false });
}

function currentAttempt(run: PipelineRun): Attempt | undefined {
  const history = run.attempt_history ?? [];
  return history.find(item => item.attempt === run.attempt) ?? history[history.length - 1];
}

/** Index of the stage in progress (6 = all done). Built only from persisted state; nothing is inferred from elapsed time. */
function stageIndex(run: PipelineRun): number {
  const phase = run.progress?.phase || run.state;
  if (run.state === 'succeeded') return 6;
  if (phase === 'queued') return 0;
  if (phase === 'claimed') return 2;
  if (phase === 'compute_registered') return 2;
  if (phase === 'awaiting_publication') return 4;
  if (phase === 'source_verification') return 4;
  const last = currentAttempt(run);
  if (!last) return 0;
  if (last.exited_at) return 4;
  return 2;
}

export function RunPipeline({ run }: { run: PipelineRun }) {
  const index = stageIndex(run);
  const stopped = run.state === 'failed' || run.state === 'cancelled';
  const cancelling = run.state === 'cancelling';
  const attempt = currentAttempt(run);
  const times = [clock(run.created_at), clock(attempt?.claimed_at), '', clock(attempt?.exited_at), '', ''];
  return <ol className="wb-pipe" aria-label="运行阶段">
    {STAGES.map((stage, i) => {
      const state = i < index ? 'done' : i === index && index < 6 ? (stopped ? (run.state === 'failed' ? 'failed' : 'stopped') : cancelling ? 'stopping' : 'now') : 'todo';
      const note = state === 'done' ? (times[i] || '✓') : state === 'now' ? (i === 2 && (run.progress?.phase || run.state) === 'claimed' ? '准备中' : times[i] || '进行中') : state === 'failed' ? '失败' : state === 'stopped' ? '已取消' : state === 'stopping' ? '等待退出' : '—';
      return <li key={stage.key} data-state={state} aria-current={state === 'now' ? 'step' : undefined}>
        <span className="wb-pipe-label">{stage.label}</span>
        <small className="wb-mono">{note}</small>
      </li>;
    })}
  </ol>;
}

export function AttemptSlots({ run }: { run: PipelineRun }) {
  const history = run.attempt_history ?? [];
  const max = Math.max(run.progress?.max_attempts ?? 0, history.length, 1);
  const running = !['succeeded', 'failed', 'cancelled'].includes(run.state);
  return <div className="wb-attempts" aria-hidden="true">
    {Array.from({ length: max }, (_, i) => {
      const item = history[i];
      const current = item && (item.attempt ?? i + 1) === (run.attempt ?? history.length);
      const tone = !item ? 'empty' : current && running ? 'now' : current && run.state === 'succeeded' ? 'ok' : current && run.state === 'failed' ? 'failed' : item.exited_at || !current ? 'spent' : 'empty';
      return <i key={i} data-tone={tone}>#{i + 1}{item?.location ? ' ' + item.location : ''}</i>;
    })}
  </div>;
}

export function PublicationChecks({ run, configLabel, fingerprint }: { run: PipelineRun; configLabel?: string; fingerprint?: string }) {
  const attempt = currentAttempt(run);
  const phase = run.progress?.phase || run.state;
  const captures = run.network_file_ids?.length ?? 0;
  const rows: { tone: string; label: string; value: string }[] = [
    { tone: captures ? 'ok' : '', label: '固定输入', value: captures ? `${captures} 个抓包 + 工艺 CSV，顺序已固定` : '未返回固定抓包清单' },
    { tone: configLabel ? 'ok' : '', label: '配置版本', value: configLabel ? configLabel + (fingerprint ? ' · ' + fingerprint.slice(0, 8) : '') : '未知' },
    { tone: attempt?.exited_at ? 'ok' : run.state === 'failed' || run.state === 'cancelled' ? 'bad' : attempt ? 'live' : '', label: '执行退出记录', value: attempt?.exited_at ? '已确认退出 ' + clock(attempt.exited_at) : attempt ? (run.state === 'failed' || run.state === 'cancelled' ? '未确认退出' : '等待子进程退出') : '尚未领取' },
    { tone: run.state === 'succeeded' ? 'ok' : phase === 'source_verification' ? 'live' : run.state === 'failed' ? 'bad' : '', label: '产物核验与发布', value: run.state === 'succeeded' ? '校验和已核对，结果已发布' : phase === 'source_verification' ? '正在核对产物校验和' : run.state === 'failed' ? '未发布' : '等待退出后核验' },
  ];
  return <ul className="wb-checks">
    {rows.map(row => <li key={row.label}><i className={'wb-led' + (row.tone === 'ok' ? ' is-ok' : row.tone === 'bad' ? ' is-bad' : row.tone === 'live' ? ' is-live' : '')} aria-hidden="true" /><span>{row.label}</span><span className="wb-checks-value">{row.value}</span></li>)}
  </ul>;
}

/** Press and hold to act at once; a plain click or keyboard activation still opens the explicit confirmation. */
export function HoldButton({ label, hint, holdMs = 1200, disabled, onClick, onHold }: { label: string; hint: string; holdMs?: number; disabled?: boolean; onClick: () => void; onHold: () => void }) {
  const [holding, setHolding] = useState(false);
  const timer = useRef(0), fired = useRef(false);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  const start = (event: React.PointerEvent) => {
    if (disabled || event.button !== 0) return;
    fired.current = false; setHolding(true);
    timer.current = window.setTimeout(() => { fired.current = true; setHolding(false); onHold(); }, holdMs);
  };
  const stop = () => { window.clearTimeout(timer.current); setHolding(false); };
  return <button type="button" className={holding ? 'wb-hold is-holding' : 'wb-hold'} style={{ ['--hold-ms' as string]: holdMs + 'ms' }} title={hint} disabled={disabled}
    onPointerDown={start} onPointerUp={stop} onPointerLeave={stop} onPointerCancel={stop}
    onClick={() => { if (fired.current) { fired.current = false; return; } onClick(); }}>
    <span className="wb-hold-fill" aria-hidden="true" /><span className="wb-hold-label">{label}</span><small aria-hidden="true">{hint}</small>
  </button>;
}
