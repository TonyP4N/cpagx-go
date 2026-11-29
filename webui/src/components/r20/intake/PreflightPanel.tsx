import React from 'react';
import { errorLabels, gapLabels, label, nextStepLabels, scopeLabels, statusLabels } from './labels';

type Row = Record<string, any>;
export type PreflightRow = { id: string; config_version_id?: string; snapshot_status?: string; created_at?: string; report?: Row };

function date(value?: string) { return value ? new Date(value).toLocaleString('zh-CN', { hour12: false }) : '—'; }

/** Shows exactly what intake preflight checks (metadata and file integrity) and marks what it does not check as unverified. */
function Report({ report, name = '预检报告' }: { report: Row; name?: string }) {
  const status = statusLabels[String(report.status)] ?? { label: String(report.status ?? '未说明'), tone: 'muted' as const };
  const errors: string[] = Array.isArray(report.errors) ? report.errors : [];
  const gaps: string[] = Array.isArray(report.material_gaps) ? report.material_gaps : [];
  const verified = Number(report.verified_file_count ?? 0), declared = Number(report.declared_file_count ?? 0);
  const unverified = (value: unknown, ok: string) => value === ok ? <span className="wb-fact-ok">{ok}</span> : <span className="wb-hatch">未核验</span>;
  return <div className="wb-pf" aria-label={name}>
    <div className="wb-pf-status">
      <span className={'wb-chip wb-chip-' + (status.tone === 'ok' ? 'ok' : status.tone === 'bad' ? 'danger' : status.tone === 'warn' ? 'warn' : 'muted')}><i className="wb-led" aria-hidden="true" />预检状态：{status.label}</span>
      <span className="wb-mono wb-pf-code">{String(report.status ?? '')}</span>
    </div>
    <p className="sr-only">错误：{errors.length} · 材料缺口：{gaps.length}</p>
    <dl className="wb-pf-grid">
      <div><dt>来源范围</dt><dd>{label(scopeLabels, report.source_scope)}</dd></div>
      <div><dt>原件核验</dt><dd><span className="wb-mono">{verified}/{declared || verified}</span><span className="wb-mini-meter" aria-hidden="true"><i style={{ width: declared ? Math.min(100, verified / declared * 100) + '%' : verified ? '100%' : '0' }} /></span></dd></div>
      <div><dt>输入指纹</dt><dd className="wb-mono" title={report.input_fingerprint || ''}>{report.input_fingerprint ? String(report.input_fingerprint).slice(0, 16) + '…' : '不可用'}</dd></div>
      <div><dt>采集覆盖范围</dt><dd>{report.collection_range_status === 'unknown' || !report.collection_range_status ? <span className="wb-hatch">待核验</span> : String(report.collection_range_status)}</dd></div>
      <div><dt>时间对齐</dt><dd>{unverified(report.alignment_status, 'verified')}</dd></div>
      <div><dt>授权</dt><dd>{report.authorization_status === 'requires_manual_review' ? <span className="wb-hatch">需人工复核</span> : String(report.authorization_status ?? '未说明')}</dd></div>
    </dl>
    {errors.length > 0 && <ul className="wb-pf-list is-bad" aria-label="预检错误">{errors.map(code => <li key={code}><i className="wb-led is-bad" aria-hidden="true" />{label(errorLabels, code)}<span className="wb-mono">{code}</span></li>)}</ul>}
    {gaps.length > 0 && <ul className="wb-pf-list is-warn" aria-label="材料缺口">{gaps.map(code => <li key={code}><i className="wb-led is-warn" aria-hidden="true" />材料缺口：{label(gapLabels, code)}<span className="wb-mono">{code}</span></li>)}</ul>}
    {!errors.length && !gaps.length && <p className="wb-pf-clean">无错误，无已报告的材料缺口。</p>}
    <p className="wb-pf-next">下一步 · {label(nextStepLabels, report.next_step)}</p>
    {Array.isArray(report.limitations) && report.limitations.length
      ? <ul className="wb-pf-limit">{report.limitations.map((item: unknown, index: number) => <li key={index}>{String(item)}</li>)}</ul>
      : <p className="wb-pf-limit">预检只核对元数据与原件完整性，不解析内容、不对齐时钟、不验证授权或工业有效性。</p>}
    <details><summary>查看完整预检报告</summary><pre>{JSON.stringify(report, null, 2)}</pre></details>
  </div>;
}

export function PreflightPanel({ canRun, canEdit, busy, intakeSelected, preflight, preflightId, preflights, historical, onRun, onShowHistory, onChoose }: {
  canRun: boolean;
  canEdit: boolean;
  busy: boolean;
  intakeSelected: boolean;
  preflight: Row | null;
  preflightId: string;
  preflights: PreflightRow[];
  historical: Row | null;
  onRun: () => void;
  onShowHistory: (id: string) => void;
  onChoose: (item: PreflightRow) => void;
}) {
  return <section className="wb-intake-panel" id="wb-step-preflight" aria-label="接收预检">
    <header className="wb-ip-head"><h2>接收预检</h2>{canEdit && <button type="button" className="wb-primary" onClick={onRun} disabled={busy || !canRun}>运行接收预检</button>}</header>
    {canEdit && !intakeSelected && <p className="wb-ip-lead">在“版本配置”中选择一个 <b>intake</b> 版本后即可预检。上传或更换原件后需要重新预检。</p>}
    {preflight ? <Report report={preflight} /> : <p className="wb-ip-empty">当前没有选中的预检。运行新预检，或在下方历史中选择一次。</p>}
    <div className="wb-pf-history" aria-label="历史预检报告">
      <p className="wb-run-label">历史预检 · {preflights.length}</p>
      {preflights.length ? <ul>{preflights.map(item => {
        const tone = statusLabels[String(item.report?.status)]?.tone;
        return <li key={item.id} className={item.id === preflightId ? 'is-selected' : ''}>
          <i className={'wb-led' + (tone === 'ok' ? ' is-ok' : tone === 'bad' ? ' is-bad' : tone === 'warn' ? ' is-warn' : '')} aria-hidden="true" />
          <span className="wb-pf-h-main"><span>{label(Object.fromEntries(Object.entries(statusLabels).map(([k, v]) => [k, v.label])), item.report?.status)}</span><span className="wb-mono">{item.id}</span></span>
          <span className="wb-pf-h-meta"><span>快照 {item.snapshot_status ?? '待核'}</span><span className="wb-mono">{date(item.created_at)}</span></span>
          <span className="wb-pf-h-actions">
            <button type="button" onClick={() => onShowHistory(item.id)}>查看历史预检 {item.id}</button>
            {canEdit && <button type="button" onClick={() => onChoose(item)}>选择运行预检 {item.id}</button>}
          </span>
        </li>;
      })}</ul> : <p className="wb-ip-empty">暂无历史预检。</p>}
      {historical && <div className="wb-pf-hist-detail" aria-label="历史预检详情">
        <p className="wb-pf-hist-head"><span>历史状态：{historical.status ?? '未说明'} · 快照 {historical.snapshot_status ?? '待核'}</span><span className="wb-mono">{String(historical.preflight_id ?? '')}</span></p>
        {historical.snapshot_status && historical.snapshot_status !== 'verified' && <p className="wb-pf-hist-warn">快照状态为 {String(historical.snapshot_status)}{historical.snapshot_reason ? '：' + String(historical.snapshot_reason) : ''}。服务端会拒绝与当前原件或配置不一致的预检。</p>}
        <Report report={historical} name="历史预检报告内容" />
      </div>}
    </div>
  </section>;
}
