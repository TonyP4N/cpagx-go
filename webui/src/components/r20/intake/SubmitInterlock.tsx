import React from 'react';

export type Gate = { ok: boolean; label: string; detail: string };

/** Every prerequisite is a visible gate; the primary action states what it is still waiting for. */
export function SubmitInterlock({ gates, canEdit, busy, canSubmit, reason, runMode, preflightId, realSource, onMode, onSubmit }: {
  gates: Gate[];
  canEdit: boolean;
  busy: boolean;
  canSubmit: boolean;
  reason: string;
  runMode: string;
  preflightId: string;
  realSource: boolean;
  onMode: (mode: string) => void;
  onSubmit: () => void;
}) {
  const met = gates.filter(gate => gate.ok).length;
  const firstOpen = gates.find(gate => !gate.ok);
  return <section className="wb-intake-panel wb-interlock" id="wb-step-submit" aria-label="提交联锁">
    <header className="wb-ip-head"><h2>提交联锁</h2><span className="wb-ip-count">{gates.length} 项中 {met} 项满足</span></header>
    <ul className="wb-gates">{gates.map(gate => <li key={gate.label} data-ok={gate.ok ? 'true' : 'false'} aria-current={gate === firstOpen ? 'step' : undefined}>
      <i className={'wb-led' + (gate.ok ? ' is-ok' : gate === firstOpen ? ' is-live' : '')} aria-hidden="true" />
      <span className="wb-gate-label">{gate.label}<span className="sr-only">{gate.ok ? '，已满足' : '，未满足'}</span></span>
      <small>{gate.detail}</small>
    </li>)}</ul>
    {realSource && <p className="wb-ip-note">真实来源保持待核验。运行完成只表示软件执行成功，不表示真实适用性通过。</p>}
    <div className="wb-submit">
      <label>运行模式<select aria-label="运行模式" value={runMode} onChange={event => onMode(event.target.value)}><option value="dual_source">离线双源分析（默认）</option><option value="dual_source_replay">顺序回放（显式配置）</option></select></label>
      <p className="wb-submit-hint">回放需选择包含版本化 replay 参数的配置；历史快照只在任务完成并校验后提供。</p>
      <p className="wb-submit-pf" aria-label="当前运行预检">运行将提交预检 ID：<span className="wb-mono">{preflightId || '未选择；由服务端判定'}</span></p>
      {canEdit ? <button type="button" className="wb-primary wb-submit-btn" disabled={busy || !canSubmit} onClick={onSubmit}>提交双源运行</button> : <p className="wb-cta-reason">当前账号无写入权限，不能提交运行。</p>}
      {canEdit && !canSubmit && <p className="wb-cta-reason">{reason}</p>}
    </div>
  </section>;
}
