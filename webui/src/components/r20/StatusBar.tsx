import React, { useEffect, useState } from 'react';

type Health = { status: 'ready' | 'not_ready' | 'unknown'; database?: boolean; storage?: boolean; checkedAt?: number };

function zoneLabel() {
  const minutes = -new Date().getTimezoneOffset();
  const sign = minutes >= 0 ? '+' : '−';
  const abs = Math.abs(minutes);
  return `UTC${sign}${String(Math.floor(abs / 60)).padStart(2, '0')}:${String(abs % 60).padStart(2, '0')}`;
}

function age(ms: number) {
  const seconds = Math.max(0, Math.round(ms / 1000));
  if (seconds < 60) return seconds + 's 前';
  const minutes = Math.floor(seconds / 60);
  return minutes < 60 ? minutes + 'min 前' : Math.floor(minutes / 60) + 'h 前';
}

type Presence = { label: string; tone: string; title: string } | null;

/**
 * Worker presence from GET /api/v3/health/workers (signed-in users only; counts, no worker names).
 * Hidden while signed out. An observation of claims or heartbeats, not a promise that a run will finish.
 */
function useWorkerPresence(): Presence {
  const [presence, setPresence] = useState<Presence>(null);
  useEffect(() => {
    let alive = true, signedOut = false;
    const check = async () => {
      try {
        const response = await fetch('/api/v3/health/workers', { cache: 'no-store', credentials: 'same-origin' });
        if (!alive) return;
        if (response.status === 401) { signedOut = true; setPresence(null); return; }
        signedOut = false;
        const value = await response.json().catch(() => ({}));
        if (!alive) return;
        if (!response.ok || value?.version !== 'worker-presence-1') {
          setPresence({ label: 'Worker 状态未知', tone: '', title: '无法读取 Worker 观测：' + (value?.error?.code ?? response.status) });
          return;
        }
        const fresh = Number(value.worker_fresh) || 0, total = Number(value.worker_total) || 0, stale = Number(value.stale_seconds) || 120;
        const seen = typeof value.newest_seen_age_seconds === 'number' ? `最近一次 ${Math.round(value.newest_seen_age_seconds)} 秒前` : '尚无观测';
        setPresence({
          label: total ? `Worker ${fresh}/${total}` : 'Worker 无记录',
          tone: fresh > 0 ? 'is-ok' : total > 0 ? 'is-bad' : 'is-warn',
          title: `${stale} 秒内有领取或心跳的 Worker：${fresh} / ${total}；${seen}。在线不代表任务一定完成。`,
        });
      } catch {
        if (alive) setPresence({ label: 'Worker 状态未知', tone: '', title: '网络错误，未能读取 Worker 观测' });
      }
    };
    void check();
    const timer = window.setInterval(() => { if (document.visibilityState === 'visible') void check(); }, 30000);
    // After sign-in the first successful API read retries at once instead of waiting a full interval.
    const retry = () => { if (signedOut) void check(); };
    window.addEventListener('wb-synced', retry);
    return () => { alive = false; window.clearInterval(timer); window.removeEventListener('wb-synced', retry); };
  }, []);
  return presence;
}

/** SCADA-style footer: service readiness from the public probe, local time zone, and the standing interpretation boundary. */
export function StatusBar() {
  const [health, setHealth] = useState<Health>({ status: 'unknown' });
  const [zone, setZone] = useState('');
  const [synced, setSynced] = useState<number>();
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const mark = () => { const at = Date.now(); setSynced(at); setNow(at); };
    window.addEventListener('wb-synced', mark);
    const tick = window.setInterval(() => setNow(Date.now()), 1000);
    return () => { window.removeEventListener('wb-synced', mark); window.clearInterval(tick); };
  }, []);
  useEffect(() => {
    setZone(zoneLabel());
    let alive = true;
    const check = async () => {
      try {
        const response = await fetch('/health/ready', { cache: 'no-store', credentials: 'same-origin' });
        const value = await response.json();
        if (!alive) return;
        const status = value?.status === 'ready' ? 'ready' : value?.status === 'not_ready' ? 'not_ready' : 'unknown';
        setHealth({ status, database: value?.checks?.database, storage: value?.checks?.storage, checkedAt: Date.now() });
      } catch {
        if (alive) setHealth({ status: 'unknown', checkedAt: Date.now() });
      }
    };
    void check();
    const timer = window.setInterval(() => { if (document.visibilityState === 'visible') void check(); }, 30000);
    return () => { alive = false; window.clearInterval(timer); };
  }, []);
  const workers = useWorkerPresence();
  const led = (value: boolean | undefined) => value === true ? 'is-ok' : value === false ? 'is-bad' : '';
  const api = health.status === 'ready' ? 'is-ok' : health.status === 'not_ready' ? 'is-bad' : '';
  return <footer className="wb-statusbar" aria-label="系统状态">
    <span title="公开就绪探针 /health/ready，每 30 秒检查"><i className={`wb-led ${api}`} aria-hidden="true" />API {health.status === 'ready' ? '就绪' : health.status === 'not_ready' ? '未就绪' : '状态未知'}</span>
    {health.database !== undefined && <span><i className={`wb-led ${led(health.database)}`} aria-hidden="true" />数据库</span>}
    {health.storage !== undefined && <span><i className={`wb-led ${led(health.storage)}`} aria-hidden="true" />存储</span>}
    {workers && <span title={workers.title}><i className={'wb-led ' + workers.tone} aria-hidden="true" />{workers.label}</span>}
    {synced !== undefined && <span className="wb-mono" title={'最近一次成功读取接口：' + new Date(synced).toLocaleTimeString('zh-CN', { hour12: false })}>
      <i className={'wb-led ' + (now - synced < 15000 ? 'is-ok' : now - synced < 120000 ? '' : 'is-warn')} aria-hidden="true" />同步 {age(now - synced)}
    </span>}
    {zone && <span className="wb-mono">{zone}</span>}
    <span className="wb-statusbar-boundary">任务完成表示软件执行成功 · 候选关系不证明攻击或因果 · 协议响应不证明物理效果</span>
  </footer>;
}
