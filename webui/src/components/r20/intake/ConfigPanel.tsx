import React from 'react';
import ConfigDetails from '../ConfigDetails';

export type ConfigRow = { id: string; kind: 'intake' | 'dual'; version: number; config_fingerprint?: string; created_at?: string };

export function ConfigPanel({ datasetId, configs, configId, canEdit, busy, configKind, configText, configError, onSelect, onKind, onText, onDraftFile, onSave }: {
  datasetId: string;
  configs: ConfigRow[];
  configId: string;
  canEdit: boolean;
  busy: boolean;
  configKind: 'intake' | 'dual';
  configText: string;
  configError: string;
  onSelect: (id: string) => void;
  onKind: (kind: 'intake' | 'dual') => void;
  onText: (text: string) => void;
  onDraftFile: (file: File) => void;
  onSave: (event: React.FormEvent) => void;
}) {
  const ordered = [...configs].sort((a, b) => a.kind === b.kind ? b.version - a.version : a.kind === 'intake' ? -1 : 1);
  const selected = configs.find(item => item.id === configId);
  return <section className="wb-intake-panel" id="wb-step-config" aria-label="版本配置">
    <header className="wb-ip-head"><h2>版本配置</h2><span className="wb-ip-count">不可变 · {configs.length} 个版本</span></header>
    <p className="wb-ip-lead">预检使用 <b>intake</b> 版本，提交运行使用 <b>dual</b> 版本。工艺 Excel 是接收格式，不代表可直接分析。</p>
    <label className="wb-cfg-select">选择配置版本<select aria-label="选择配置版本" value={configId} onChange={event => onSelect(event.target.value)}><option value="">选择版本</option>{configs.map(config => <option key={config.id} value={config.id}>{config.kind} v{config.version} · {config.id}</option>)}</select></label>
    {ordered.length ? <ul className="wb-cfg-list">{ordered.map(config => <li key={config.id}>
      <button type="button" className={config.id === configId ? 'wb-cfg-item is-selected' : 'wb-cfg-item'} aria-pressed={config.id === configId} onClick={() => onSelect(config.id)}>
        <span className="wb-radio" aria-hidden="true" />
        <span><span className="wb-mono">{config.kind} v{config.version}</span><span className="wb-cfg-kind"> · {config.kind === 'intake' ? '接收预检' : '双源分析'}</span></span>
        <span className="wb-mono wb-cfg-fp" title={config.config_fingerprint}>{(config.config_fingerprint || '').slice(0, 8) || '无指纹'}</span>
      </button>
    </li>)}</ul> : <p className="wb-ip-empty">尚无配置版本。保存 intake 与 dual 配置后才能预检和提交。</p>}
    {selected && <>
      <p className="wb-cfg-fpline">配置指纹：<span className="wb-mono">{selected.config_fingerprint ?? '未提供'}</span></p>
      <ConfigDetails key={configId} datasetId={datasetId} configId={configId} configs={configs} />
    </>}
    {canEdit && <form onSubmit={onSave} className="wb-cfg-form">
      <p className="wb-run-label">保存新版本</p>
      <div className="wb-cfg-form-row">
        <label>配置类型<select aria-label="配置类型" value={configKind} onChange={event => onKind(event.target.value as 'intake' | 'dual')}><option value="intake">接收预检</option><option value="dual">双源分析</option></select></label>
        <label className="wb-upload-file">从配置文件填入草稿<input type="file" name="config-file" accept=".json,application/json" onChange={event => { const file = event.target.files?.[0]; if (file) onDraftFile(file); }} /></label>
      </div>
      <label className="wb-cfg-json">配置 JSON<textarea aria-label="配置 JSON" aria-invalid={!!configError} aria-describedby={configError ? 'wb-config-error' : undefined} required value={configText} onChange={event => onText(event.target.value)} rows={6} spellCheck={false} placeholder='{ "association": { "window_s": 20 } }' /></label>
      {configError && <p id="wb-config-error" role="alert" className="wb-ip-warn">{configError}</p>}
      <button type="submit" disabled={busy}>保存新版本</button>
    </form>}
  </section>;
}
