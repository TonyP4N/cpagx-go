import React from 'react';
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
  return <header className="wb-topbar">
    <div className="wb-brand"><BrandMark /><h1>CPAG</h1></div>
    {user && <div className="wb-context-compact" role="group" aria-label="当前工作上下文">
      <button type="button" id="wb-open-dataset" className="wb-crumb" onClick={onOpenDatasets}>
        <small className="wb-crumb-key" aria-hidden="true">DATASET</small>
        <span className="wb-crumb-value">{datasetName}</span>
        <Icon name="caret" className="wb-crumb-caret" />
      </button>
      <span className="wb-crumb">
        <small className="wb-crumb-key" aria-hidden="true">CONFIG</small>
        <span className="wb-context-config wb-mono" title={configLabel}>{configLabel}</span>
      </span>
      <span className="wb-crumb wb-crumb-run">
        <small className="wb-crumb-key" aria-hidden="true">RUN</small>
        <span className="wb-context-run wb-mono" title={run?.id || ''}>{run ? run.id.slice(0, 8) + (run.id.length > 8 ? '…' : '') : '无运行'}</span>
        <StatusChip state={run?.state || 'idle'} label={phaseLabel} />
        {run && <button type="button" className="wb-crumb-btn" onClick={onCopyRun}>复制</button>}
      </span>
      <span className="wb-crumb-actions">
        <button type="button" className="wb-crumb-btn" onClick={onClearRun} disabled={!run}>清运行</button>
        <button type="button" className="wb-crumb-btn" onClick={onCopyLink}>复制深链</button>
        <button type="button" className="wb-crumb-btn" onClick={onOpenTasks}>开任务</button>
      </span>
    </div>}
    <div className="wb-top-actions">
      {user && onOpenPalette && <button type="button" className="wb-palette-btn" aria-label="打开命令面板" aria-keyshortcuts="Meta+K Control+K" onClick={onOpenPalette}>
        <Icon name="search" /><span aria-hidden="true">跳转…</span><kbd aria-hidden="true">{mac ? '⌘K' : 'Ctrl K'}</kbd>
      </button>}
      <button type="button" className="wb-theme-toggle" aria-label={`切换为${nextTheme}主题`} title={`切换为${nextTheme}主题`} onClick={onToggleTheme}>
        <Icon name={theme === 'light' ? 'moon' : 'sun'} /><span aria-hidden="true">{nextTheme}</span>
      </button>
      <button type="button" id="wb-boundary-toggle" aria-expanded={boundaryOpen} title="判读边界" onClick={onToggleBoundary}>判读边界</button>
      {user ? <><span className="wb-user" aria-label="当前用户"><span className="wb-mono">{user.username}</span><small>{user.role}</small></span><button type="button" onClick={onLogout} disabled={busy}>退出</button></> : <span>请登录</span>}
    </div>
  </header>;
}
