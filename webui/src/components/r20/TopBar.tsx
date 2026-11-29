import React, { useEffect, useRef, useState } from 'react';
import { ContextRun } from './ContextBar';
import { BrandMark, Icon } from './icons';
import { StatusChip } from './StatusChip';
import { Theme } from './theme';

export function TopBar({
  user,
  busy,
  datasetName,
  configLabel,
  run,
  phaseLabel,
  boundaryOpen,
  theme,
  onLogout,
  onOpenDatasets,
  onOpenTasks,
  onClearRun,
  onCopyRun,
  onCopyLink,
  onToggleBoundary,
  onToggleTheme,
  onOpenPalette,
}: {
  user: { username: string; role: string } | null;
  busy: boolean;
  datasetName: string;
  configLabel: string;
  run: ContextRun | null;
  phaseLabel: string;
  boundaryOpen: boolean;
  theme: Theme;
  onLogout: () => void;
  onOpenDatasets: () => void;
  onOpenTasks: () => void;
  onClearRun: () => void;
  onCopyRun: () => void;
  onCopyLink: () => void;
  onToggleBoundary: () => void;
  onToggleTheme: () => void;
  onOpenPalette?: () => void;
}) {
  const mac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform || '');
  const nextTheme = theme === 'light' ? '深色' : '浅色';
  const runShort = run ? run.id.slice(0, 8) : '';
  return <header className="wb-topbar">
    <div className="wb-brand"><BrandMark /><h1>CPAG</h1></div>
    {user && <div className="wb-context-compact" role="group" aria-label="当前工作上下文">
      <button type="button" id="wb-open-dataset" className="wb-crumb wb-crumb-dataset" onClick={onOpenDatasets} title={datasetName}>
        <small className="wb-crumb-key" aria-hidden="true">DATASET</small>
        <span className="wb-crumb-value">{datasetName}</span>
        <Icon name="caret" className="wb-crumb-caret" />
      </button>
      <span className="wb-crumb wb-crumb-config" title={'配置 ' + configLabel}>
        <small className="wb-crumb-key" aria-hidden="true">CONFIG</small>
        <span className="wb-context-config wb-mono">{configLabel}</span>
      </span>
      <span className="wb-crumb wb-crumb-run" title={run ? `运行 ${run.id} · ${phaseLabel}` : '无运行'}>
        <small className="wb-crumb-key" aria-hidden="true">RUN</small>
        <span className="wb-context-run wb-mono">{run ? runShort : '无运行'}</span>
        <StatusChip state={run?.state || 'idle'} label={phaseLabel} />
      </span>
    </div>}
    {user && <ContextMenu datasetName={datasetName} configLabel={configLabel} run={run} phaseLabel={phaseLabel} onClearRun={onClearRun} onCopyRun={onCopyRun} onCopyLink={onCopyLink} onOpenTasks={onOpenTasks} onOpenPalette={onOpenPalette} user={user} />}
    <div className="wb-top-actions">
      {user && onOpenPalette && <button type="button" className="wb-palette-btn" aria-label="打开命令面板" aria-keyshortcuts="Meta+K Control+K" title={`命令面板（${mac ? '⌘K' : 'Ctrl K'}）`} onClick={onOpenPalette}>
        <Icon name="search" /><span className="wb-top-label" aria-hidden="true">跳转…</span><kbd aria-hidden="true">{mac ? '⌘K' : 'Ctrl K'}</kbd>
      </button>}
      <button type="button" className="wb-theme-toggle" aria-label={`切换为${nextTheme}主题`} title={`切换为${nextTheme}主题`} onClick={onToggleTheme}>
        <Icon name={theme === 'light' ? 'moon' : 'sun'} /><span className="wb-top-label" aria-hidden="true">{nextTheme}</span>
      </button>
      <button type="button" id="wb-boundary-toggle" aria-expanded={boundaryOpen} title="判读边界" onClick={onToggleBoundary}>判读边界</button>
      {user ? <><span className="wb-user" aria-label="当前用户" title={`${user.username} · ${user.role}`}><span className="wb-mono">{user.username}</span><small>{user.role}</small></span><button type="button" onClick={onLogout} disabled={busy}>退出</button></> : <span>请登录</span>}
    </div>
  </header>;
}

/**
 * One disclosure for everything that does not fit the bar: the full context (dataset, config, whole run id
 * and stage, user) and the run actions. It is always available, so nothing is lost at any width.
 */
function ContextMenu({ datasetName, configLabel, run, phaseLabel, user, onClearRun, onCopyRun, onCopyLink, onOpenTasks, onOpenPalette }: {
  datasetName: string; configLabel: string; run: ContextRun | null; phaseLabel: string; user: { username: string; role: string };
  onClearRun: () => void; onCopyRun: () => void; onCopyLink: () => void; onOpenTasks: () => void; onOpenPalette?: () => void;
}) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null), toggle = useRef<HTMLButtonElement>(null), panel = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    panel.current?.querySelector<HTMLElement>('button:not(:disabled)')?.focus();
    const away = (event: MouseEvent) => { if (!root.current?.contains(event.target as Node)) setOpen(false); };
    document.addEventListener('mousedown', away);
    return () => document.removeEventListener('mousedown', away);
  }, [open]);
  const act = (fn: () => void) => () => { setOpen(false); toggle.current?.focus(); fn(); };
  return <div className="wb-ctx-menu" ref={root} onKeyDown={event => { if (event.key === 'Escape' && open) { event.stopPropagation(); setOpen(false); toggle.current?.focus(); } }}
    onBlur={event => { if (open && !root.current?.contains(event.relatedTarget as Node)) setOpen(false); }}>
    <button type="button" ref={toggle} className="wb-ctx-toggle" aria-expanded={open} aria-controls="wb-ctx-panel" aria-label="上下文与操作" title="上下文与操作" onClick={() => setOpen(value => !value)}>
      <Icon name="more" />
    </button>
    {open && <div id="wb-ctx-panel" className="wb-ctx-panel" ref={panel} role="region" aria-label="上下文与操作">
      <dl className="wb-ctx-facts">
        <dt className="wb-mono">DATASET</dt><dd>{datasetName}</dd>
        <dt className="wb-mono">CONFIG</dt><dd className="wb-mono">{configLabel}</dd>
        <dt className="wb-mono">RUN</dt><dd>{run ? <><span className="wb-mono wb-ctx-runid">{run.id}</span><StatusChip state={run.state} label={phaseLabel} /></> : '无运行'}</dd>
        <dt className="wb-mono">USER</dt><dd><span className="wb-mono">{user.username}</span> · {user.role}</dd>
      </dl>
      <div className="wb-ctx-actions">
        <button type="button" onClick={act(onCopyRun)} disabled={!run}>复制运行 ID</button>
        <button type="button" onClick={act(onCopyLink)}>复制深链</button>
        <button type="button" onClick={act(onOpenTasks)}>打开任务中心</button>
        <button type="button" onClick={act(onClearRun)} disabled={!run}>清除当前运行</button>
        {onOpenPalette && <button type="button" className="wb-ctx-palette" onClick={act(onOpenPalette)}>命令面板</button>}
      </div>
    </div>}
  </div>;
}
