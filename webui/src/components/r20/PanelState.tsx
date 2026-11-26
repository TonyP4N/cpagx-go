import React from 'react';

/**
 * Panel-level states shared by the workbench views. Errors stay inside the panel they belong to
 * (no global banner for view failures), and loading shows skeleton rows shaped like the content.
 */
export function PanelError({ message, detail, onRetry, retryLabel = '重新核验', busy = false }: {
  message: string; detail?: React.ReactNode; onRetry?: () => void; retryLabel?: string; busy?: boolean;
}) {
  return <div role="alert" className="wb-panel-error">
    <span className="wb-panel-error-code wb-mono" aria-hidden="true">ERR</span>
    <div className="wb-panel-error-body">
      <p className="wb-panel-error-msg">{message}</p>
      {detail && <p className="wb-panel-error-detail">{detail}</p>}
    </div>
    {onRetry && <button type="button" className="wb-panel-error-retry" disabled={busy} onClick={onRetry}>{retryLabel}</button>}
  </div>;
}

/** Skeleton rows with a status line. `shape` picks the silhouette: list rows, metric tiles, or a canvas. */
export function SkeletonBlock({ label, rows = 4, shape = 'rows' }: { label: string; rows?: number; shape?: 'rows' | 'tiles' | 'canvas' }) {
  return <div className={'wb-skel wb-skel-' + shape} role="status" aria-live="polite">
    <p className="wb-skel-label"><span className="wb-pulse" aria-hidden="true" />{label}</p>
    <div className="wb-skel-body" aria-hidden="true">
      {shape === 'canvas'
        ? <span className="wb-skel-canvas" />
        : Array.from({ length: rows }, (_, index) => <span key={index} className="wb-skel-row" style={{ ['--w' as string]: `${92 - (index * 17) % 38}%` }} />)}
    </div>
  </div>;
}

/** Empty state: what is missing, and the next useful step. */
export function EmptyState({ code = 'EMPTY', title, children, action }: { code?: string; title: string; children?: React.ReactNode; action?: React.ReactNode }) {
  return <div className="wb-empty-state">
    <span className="wb-empty-code wb-mono" aria-hidden="true">{code}</span>
    <h3 className="wb-empty-title">{title}</h3>
    {children && <div className="wb-empty-body">{children}</div>}
    {action && <div className="wb-empty-action">{action}</div>}
  </div>;
}
