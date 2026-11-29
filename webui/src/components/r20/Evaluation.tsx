import React, { useEffect, useRef, useState } from 'react';
import { HistoryProps, Row, evaluationEvidenceTargets, historySelection, number, request, time, writeHistorySelection } from './historyModel';
import { EmptyState, PanelError, SkeletonBlock } from './PanelState';
import { RawRefs } from './analysis/RawRefs';
import { shortHash } from './analysis/EvidenceInspector';

const groups: Row = { false_positives: '未匹配预测（FP）', false_negatives: '未匹配参考事件（FN）', matches: '一对一匹配（TP）', disputed_predictions: '争议排除预测', disputed_references: '争议排除参考' };
const groupCodes: Row = { false_positives: 'FP', false_negatives: 'FN', matches: 'TP', disputed_predictions: 'EXCL·P', disputed_references: 'EXCL·R' };
const metricDefs: [string, string, string][] = [['precision', '精确率', 'PRECISION'], ['recall', '召回率', 'RECALL'], ['unmatched_predictions_per_normal_hour', '每正常小时未匹配预测', 'FP / NORMAL HOUR']];
const ratioMetric = (key: string) => key === 'precision' || key === 'recall';

function MetricTile({ code, label, metric, ratio }: { code: string; label: string; metric: Row | undefined; ratio: boolean }) {
  const value = metric?.value, numerator = metric?.numerator, denominator = metric?.denominator;
  const available = typeof value === 'number';
  const share = ratio && typeof numerator === 'number' && typeof denominator === 'number' && denominator > 0 ? Math.max(0, Math.min(1, numerator / denominator)) : null;
  return <article className={'wb-card wb-metric wb-eval-tile' + (available ? '' : ' is-unavailable')}>
    <p className="wb-metric-label"><span className="wb-mono">{code}</span></p>
    <h4>{label}</h4>
    <p className="wb-metric-value tabular-nums">{available && ratio ? (value * 100).toFixed(1) + '%' : number(value)}</p>
    {available && ratio && <p className="wb-eval-raw tabular-nums wb-mono">= {number(value)}</p>}
    <div className="wb-eval-bar" aria-hidden="true">{share !== null ? <i style={{ width: share * 100 + '%' }} /> : <span className="wb-eval-bar-void" />}</div>
    <p className="wb-eval-frac tabular-nums">分子 {number(numerator)} / 分母 {number(denominator)}</p>
    {metric?.unavailable_reason && <p className="wb-eval-unavail break-all"><span className="wb-hatch wb-mono">N/A</span>不可用：{metric.unavailable_reason}</p>}
  </article>;
}

/** Split blocks drawn on their own published interval bounds; nothing between blocks is implied. */
function SplitStrip({ blocks }: { blocks: Row[] }) {
  const spans = blocks.map(block => ({ block, start: Date.parse(block.start), end: Date.parse(block.end) })).filter(item => Number.isFinite(item.start) && Number.isFinite(item.end) && item.end > item.start);
  if (!spans.length) return null;
  const lo = Math.min(...spans.map(item => item.start)), hi = Math.max(...spans.map(item => item.end)), span = Math.max(1, hi - lo);
  return <div className="wb-split" aria-hidden="true">
    <div className="wb-split-track">{spans.map(({ block, start, end }, index) => <span key={index} className={'wb-split-block is-' + String(block.partition ?? 'other').replace(/[^a-z0-9_-]/gi, '')} style={{ left: ((start - lo) / span) * 100 + '%', width: Math.max(0.6, ((end - start) / span) * 100) + '%' }} title={`${block.partition} / ${block.batch}`}><em>{block.partition}</em></span>)}</div>
    <div className="wb-split-scale wb-mono"><span>{time(new Date(lo).toISOString())}</span><span>{time(new Date(hi).toISOString())}</span></div>
  </div>;
}

export default function Evaluation({ runId, datasetId, onError, canImport }: HistoryProps & { canImport: boolean }) {
  const [inventory, setInventory] = useState<Row[]>([]), [selected, setSelected] = useState(''), [output, setOutput] = useState<Row | null>(null);
  const [blockOffset, setBlockOffset] = useState(0);
  const [category, setCategory] = useState('false_positives'), [offset, setOffset] = useState(0), [evidence, setEvidence] = useState<Row | null>(null);
  const [evidenceBusy, setEvidenceBusy] = useState(false), [inspected, setInspected] = useState<{ id: string; reference: boolean } | null>(null);
  const [error, setError] = useState(''), [busy, setBusy] = useState(false), [refresh, setRefresh] = useState(0);
  const generation = useRef(0), evidenceGeneration = useRef(0), report = useRef(onError); report.current = onError;
  const evidenceRef = useRef<HTMLElement>(null);
  const base = `/runs/${encodeURIComponent(runId)}/evaluations`;
  const fail = (reason: unknown) => { const message = (reason as Error).message; generation.current++; evidenceGeneration.current++; setOutput(null); setEvidence(null); setEvidenceBusy(false); setBusy(false); setError(message); report.current(message); };
  useEffect(() => {
    const controller = new AbortController(); generation.current++; evidenceGeneration.current++; setInventory([]); setSelected(''); setOutput(null); setEvidence(null); setEvidenceBusy(false); setError('');
    if (!runId) return;
    setBusy(true);
    request(base, controller.signal).then(value => { if (controller.signal.aborted) return; const items = value.evaluations ?? []; const saved = historySelection(location.search, 'evaluation', runId, datasetId); setInventory(items); setSelected(items.some((item: Row) => item.id === saved) ? saved : items[0]?.id ?? ''); report.current(''); }).catch(reason => { if (!controller.signal.aborted) fail(reason); }).finally(() => { if (!controller.signal.aborted) setBusy(false); });
    return () => { controller.abort(); generation.current++; evidenceGeneration.current++; };
  }, [runId, datasetId, refresh]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    const restore = () => { const value = historySelection(location.search, 'evaluation', runId, datasetId); chooseEvaluation(inventory.some(item => item.id === value) ? value : inventory[0]?.id ?? '', false); };
    window.addEventListener('popstate', restore); return () => window.removeEventListener('popstate', restore);
  }, [runId, datasetId, inventory, selected]);
  function chooseEvaluation(value: string, sync = true) {
    if (value !== selected) { generation.current++; evidenceGeneration.current++; setOutput(null); setEvidence(null); setEvidenceBusy(false); setInspected(null); setSelected(value); }
    if (sync) writeHistorySelection('evaluation', value, runId, datasetId);
  }
  useEffect(() => {
    const controller = new AbortController(); const ticket = ++generation.current; evidenceGeneration.current++;
    setOutput(null); setEvidence(null); setEvidenceBusy(false); setInspected(null); setOffset(0); setBlockOffset(0); setError(''); if (!selected) return;
    setBusy(true);
    request(base + '/' + encodeURIComponent(selected), controller.signal).then(value => { if (ticket === generation.current) { setOutput(value); report.current(''); } }).catch(reason => { if (!controller.signal.aborted && ticket === generation.current) fail(reason); }).finally(() => { if (ticket === generation.current) setBusy(false); });
    return () => controller.abort();
  }, [selected]); // eslint-disable-line react-hooks/exhaustive-deps
  async function inspect(event: Row, reference: boolean) {
    const ticket = generation.current, query = ++evidenceGeneration.current; setEvidence(null); setEvidenceBusy(true); setInspected({ id: event.id, reference });
    try { const params = new URLSearchParams({ event: event.id, ...(reference ? { reference: 'true' } : {}) }); const value = await request(base + '/' + encodeURIComponent(selected) + '/evidence?' + params); if (ticket === generation.current && query === evidenceGeneration.current) { setEvidence(value.evidence); report.current(''); window.setTimeout(() => evidenceRef.current?.scrollIntoView({ block: 'nearest', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' }), 0); } }
    catch (reason) { if (ticket === generation.current && query === evidenceGeneration.current) { setOutput(null); fail(reason); } }
    finally { if (ticket === generation.current && query === evidenceGeneration.current) setEvidenceBusy(false); }
  }
  async function importBundle(file: File) {
    if (file.size > 128 * 1024 * 1024) { fail(new Error('评估包超过 128 MiB 上限，请使用受支持的版本化评估包')); return; }
    const ticket = ++generation.current; evidenceGeneration.current++; setOutput(null); setEvidence(null); setEvidenceBusy(false); setError(''); setBusy(true);
    try { const response = await fetch('/api/v3' + base, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: await file.text() }); const value = await response.json(); if (!response.ok) throw new Error(`${response.status} ${value.error?.code}：${value.error?.message}`); if (ticket === generation.current) { writeHistorySelection('evaluation', value.evaluation.id, runId, datasetId); setSelected(value.evaluation.id); setInventory(items => [value.evaluation, ...items.filter(item => item.id !== value.evaluation.id)]); setRefresh(v => v + 1); } }
    catch (reason) { if (ticket === generation.current) fail(reason); }
    finally { if (ticket === generation.current) setBusy(false); }
  }
  const result = output?.result, details = result?.details, record = result?.record, context = output?.context;
  const entries = category === 'disputed_predictions' ? details?.excluded?.predictions : category === 'disputed_references' ? details?.excluded?.reference_events : details?.[category];
  const rows: Row[] = Array.isArray(entries) ? entries : [];
  const metadata = [['评估包版本', result?.bundle_binding?.version], ['匹配版本', details?.matching_policy?.version], ['标注版本', record?.annotation_version], ['标注来源', record?.label_source], ['配置指纹', result?.config_fingerprint], ['输入指纹', result?.input_fingerprint], ['划分指纹', record?.data_split], ['冻结时刻', time(context?.freeze?.observed_frozen_at)], ['保留集开放时刻', time(context?.registration?.holdout_opened_at)], ['时间容差（秒）', number(details?.matching_policy?.tolerance_seconds)], ['隔离间隔（秒）', number(context?.split?.isolation_seconds)]];
  const counts = (key: string) => details?.metrics?.[key] ?? record?.metrics?.[key];
  const excluded = [...(Array.isArray(details?.excluded?.predictions) ? details.excluded.predictions : []), ...(Array.isArray(details?.excluded?.reference_events) ? details.excluded.reference_events : [])];
  const evidenceRows: Row[] = Array.isArray(evidence?.verified_original_evidence) ? evidence!.verified_original_evidence : Array.isArray(evidence?.evidence?.verified_original_evidence) ? evidence!.evidence.verified_original_evidence : [];
  const resolved = evidence?.resolved_record;
  return <div className="wb-eval min-w-0">
    <header className="wb-page-toolbar"><h2>独立评估</h2><p>核对冻结版本、保留集与事件匹配。观测指标不代表工业告警、攻击或路径准确率。</p></header>
    {!runId ? <EmptyState code="NO RUN" title="先选择一个运行，再查看已保存评估。">评估绑定到具体运行与当前发布；在任务中心选择运行后回到这里。</EmptyState> : <>
      <p className="wb-context-line wb-mono" translate="no">DATASET {datasetId} · RUN {runId}</p>
      <div className="wb-card wb-eval-picker">
        <label className="wb-eval-select">已保存评估<select name="evaluation-id" value={selected} onChange={event => chooseEvaluation(event.target.value)}><option value="">选择评估</option>{inventory.map(item => <option key={item.id} value={item.id}>{time(item.created_at)} · {item.id}</option>)}</select></label>
        <button type="button" className="wb-btn" onClick={() => setRefresh(value => value + 1)}>刷新列表</button>
        {canImport && <label className="wb-eval-import">导入已冻结评估包<input name="evaluation-bundle" type="file" accept=".json,application/json" disabled={busy} onChange={event => { const file = event.target.files?.[0]; event.target.value = ''; if (file) void importBundle(file); }} /></label>}
        <p className="wb-eval-picker-note">列表最多显示最近 100 件保存元数据；每次详情、下载和原件查询都会重新核验当前发布与原始字节。导入需数据集写权限。</p>
      </div>
      {busy && <SkeletonBlock shape="tiles" rows={3} label="正在核验评估与当前发布绑定…" />}
      {error && <PanelError message={error} detail="请检查权限、当前发布与评估原件后刷新。" onRetry={() => setRefresh(value => value + 1)} retryLabel="重新读取评估" busy={busy} />}
      {!busy && !error && !inventory.length && <EmptyState code="NO EVALUATION" title="此运行尚无已保存评估。">可导入独立制作并冻结的评估包；分析输出不能充当参考标注。</EmptyState>}
      {result && <>
      <section className="wb-nature wb-eval-scope" aria-label="评估适用范围">
        <span className="wb-mono wb-faint">SCOPE</span>
        <h3 className="font-semibold">{result.status === 'synthetic_software_test' ? '合成软件计算' : '未执行真实工业评估'}</h3>
        <p className="text-sm">{record?.synthetic === true ? '以下数值仅验证软件与匹配方法。' : '真实来源声明不形成有效工业评估；保留指标不可用原因。'} 路径准确率：缺少独立路径参考，不计算。</p>
        <p className="text-xs break-all">参考状态：{result.bundle_binding?.reference_status ?? '仅声明，未核验原件'}</p>
      </section>
      <section aria-label="指标与分母" className="wb-metric-row wb-eval-metrics">
        <div className="wb-eval-metrics-head"><h3 className="font-semibold">指标与分母</h3>
          <p className="wb-eval-counts tabular-nums">TP {number(counts('tp'))} · FP {number(counts('fp'))} · FN {number(counts('fn'))}</p></div>
        <div className="wb-eval-tiles">{metricDefs.map(([key, label, code]) => <MetricTile key={key} code={code} label={label} metric={details?.metrics?.[key]} ratio={ratioMetric(key)} />)}</div>
        <p className="wb-replay-note">正常时长 {number(details?.normal_duration?.counted_seconds)} 秒；剔除争议时长 {number(details?.normal_duration?.excluded_seconds)} 秒。零分母保持不可用。</p>
        <details><summary>分类型指标与正常时长计算</summary><pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all text-xs">{JSON.stringify({ by_kind: details?.by_kind, normal_duration: details?.normal_duration, error_analysis: record?.error_analysis }, null, 2)}</pre></details>
      </section>
      <div className="wb-eval-grid">
        <div className="wb-eval-main">
          <section aria-label="错误追溯" className="wb-card wb-eval-errors">
            <div className="wb-eval-errors-head"><h3 className="font-semibold">匹配与错误追溯</h3>
              <label>查看类型<select name="evaluation-errors" value={category} onChange={event => { setCategory(event.target.value); setOffset(0); setEvidence(null); setEvidenceBusy(false); setInspected(null); evidenceGeneration.current++; }}>{Object.entries(groups).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label></div>
            <p className="wb-replay-note">共 {number(rows.length)} 项，每页 10 项；争议区间不参与分子或事件分母。</p>
            {!rows.length && <p className="wb-empty-panel">此类别没有记录{!details ? '；该历史评估没有详细匹配侧表' : ''}。</p>}
            {!!rows.length && <div className="wb-table-wrap"><table className="wb-data-table wb-eval-table"><thead><tr><th>类别</th><th>实例</th><th>原因</th><th>核查</th></tr></thead><tbody>{rows.slice(offset, offset + 10).map((row, index) => {
              const { prediction, reference } = evaluationEvidenceTargets(row, category);
              const active = inspected && (inspected.id === prediction?.id || inspected.id === reference?.id);
              return <tr key={prediction?.id ?? reference?.id ?? index} className={active ? 'is-selected' : undefined}>
                <td><span className="wb-mono wb-eval-code">{groupCodes[category]}</span></td>
                <td className="break-all wb-mono">{prediction?.id}{prediction && reference ? ' → ' : ''}{reference?.id}</td>
                <td>{row.reason ?? `匹配时间差 ${number(row.absolute_time_difference_seconds)} 秒`}</td>
                <td><div className="wb-eval-actions">{prediction && <button type="button" className="wb-btn" onClick={() => void inspect(prediction, false)}>核验预测原件</button>}{reference && <button type="button" className="wb-btn" onClick={() => void inspect(reference, true)}>核验独立参考原件</button>}<details><summary>事件、匹配原因与定位</summary><pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all text-xs">{JSON.stringify(row, null, 2)}</pre></details></div></td>
              </tr>;
            })}</tbody></table></div>}
            <div className="wb-pager"><button type="button" className="wb-btn" disabled={!offset} onClick={() => setOffset(Math.max(0, offset - 10))}>上一页错误</button><button type="button" className="wb-btn" disabled={offset + 10 >= rows.length} onClick={() => setOffset(offset + 10)}>下一页错误</button></div>
          </section>
          {evidenceBusy && <SkeletonBlock rows={3} label="正在核验当前评估事件的原件与定位…" />}
          {evidence && <section ref={evidenceRef} aria-label="评估原始证据" className="wb-card wb-eval-evidence">
            <header className="wb-insp-head"><span className="wb-mono wb-faint">{inspected?.reference ? 'REFERENCE' : 'PREDICTION'} · {inspected?.id}</span><h3 className="font-semibold">当前评估的核验原件</h3></header>
            <p className="wb-replay-note">旧版声明引用与已核验原件的状态以服务返回为准。</p>
            {evidence.status && <p className="wb-eval-status"><span className="wb-mono">{String(evidence.status)}</span></p>}
            {resolved && <dl className="wb-kv">{resolved.record_number != null && <><dt>记录</dt><dd className="tabular-nums">{resolved.record_number}</dd></>}{evidence.original?.sha256 && <><dt>SHA-256</dt><dd><code title={evidence.original.sha256}>{shortHash(String(evidence.original.sha256))}</code></dd></>}{resolved.values && typeof resolved.values === 'object' && Object.entries(resolved.values).slice(0, 8).map(([key, value]) => <React.Fragment key={key}><dt>{key}</dt><dd className="break-all">{String(value)}</dd></React.Fragment>)}</dl>}
            {!!evidenceRows.length && <RawRefs rows={evidenceRows} limit={10} />}
            <h4 className="wb-json-label">完整核验响应</h4>
            <pre className="wb-json mt-2 max-h-96 overflow-auto whitespace-pre-wrap break-all text-xs">{JSON.stringify(evidence, null, 2)}</pre>
          </section>}
        </div>
        <aside className="wb-eval-side">
          <section aria-label="版本与划分" className="wb-card wb-eval-frozen">
            <h3 className="font-semibold"><span className="wb-mono wb-faint">FROZEN</span>冻结版本与数据划分</h3>
            <dl className="wb-kv wb-eval-kv">{metadata.map(([label, value]) => <React.Fragment key={label}><dt>{label}</dt><dd className="break-all" translate="no">{typeof value === 'string' && /指纹$/.test(label as string) && value.length > 24 ? <code title={value}>{value.slice(0, 12)}…{value.slice(-6)}</code> : value ?? '未提供'}</dd></React.Fragment>)}</dl>
            {context?.split?.blocks?.length > 0 && <SplitStrip blocks={context.split.blocks} />}
            <p className="wb-replay-note">匹配仅使用保留集；按批次、类型、资产及时间容差做最大基数一对一匹配。重复预测不能复用同一参考事件。独立性与开启时间属于来源声明，不构成密码学保管链证明。</p>
            {context?.split?.blocks?.length > 0 && <div className="wb-eval-blocks"><table className="wb-data-table"><caption className="sr-only">冻结数据划分</caption><thead><tr><th scope="col">划分 / 批次</th><th scope="col">区间（左闭右开）</th><th scope="col">正常区间</th></tr></thead><tbody>{context.split.blocks.slice(blockOffset, blockOffset + 10).map((block: Row, index: number) => <tr key={index}><td className="break-all">{block.partition} / {block.batch}</td><td>{time(block.start)} — {time(block.end)}</td><td>{block.normal ? '是' : '否'}</td></tr>)}</tbody></table><div className="wb-pager"><span className="tabular-nums">划分区间 {blockOffset + 1}—{Math.min(blockOffset + 10, context.split.blocks.length)} / {context.split.blocks.length}</span><button type="button" className="wb-btn" disabled={!blockOffset} onClick={() => setBlockOffset(Math.max(0, blockOffset - 10))}>上一页区间</button><button type="button" className="wb-btn" disabled={blockOffset + 10 >= context.split.blocks.length} onClick={() => setBlockOffset(blockOffset + 10)}>下一页区间</button></div></div>}
            <details><summary>注册阈值、争议区间与冻结依据</summary><pre className="mt-3 max-h-80 overflow-auto whitespace-pre-wrap break-all text-xs">{JSON.stringify(context ?? { status: '响应未携带冻结上下文；请下载完整评估包。' }, null, 2)}</pre></details>
          </section>
          <section aria-label="排除原因" className="wb-card wb-eval-excluded"><h3 className="font-semibold">排除原因</h3>{excluded.length ? <ul>{excluded.map((item: Row, index: number) => <li key={item?.id || index}><span className="wb-mono">{item?.id}</span>{item?.reason || item?.id || '未命名排除'}</li>)}</ul> : <p className="wb-empty">无排除</p>}</section>
          <a className="wb-btn wb-eval-download" href={'/api/v3' + base + '/' + encodeURIComponent(selected) + '/download'}>下载完整已核验评估包</a>
        </aside>
      </div>
      </>}
    </>}
  </div>;
}
