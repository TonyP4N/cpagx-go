import React, { useRef, useState } from 'react';
import { bytes } from './labels';

export type SourceInventory = { version?: string; format?: string; unit?: 'frames' | 'records'; count?: number; columns?: number; status: string; reason?: string; basis?: string };
export type SourceFile = { id: string; role: string; filename?: string; name?: string; sha256: string; size_bytes: number; inventory?: SourceInventory };

const grouped = (value: number) => new Intl.NumberFormat('zh-CN').format(value);
/** Display-only container count from the API. Says nothing about protocol content, timestamps or coverage. */
function InventoryLine({ inventory }: { inventory?: SourceInventory }) {
  if (!inventory) return null;
  const unit = inventory.unit === 'frames' ? '帧' : '条记录';
  const counted = typeof inventory.count === 'number' ? `${grouped(inventory.count)} ${unit}` : '';
  const columns = typeof inventory.columns === 'number' ? ` · ${inventory.columns} 列` : '';
  const tone = inventory.status === 'counted' ? '' : inventory.status === 'truncated' || inventory.status === 'invalid' ? ' is-warn' : ' is-muted';
  const text = inventory.status === 'counted' ? counted + columns
    : inventory.status === 'truncated' ? `文件截断：完整记录 ${counted}`
    : inventory.status === 'invalid' ? `无法完整计数${counted ? `（已读 ${counted}）` : ''}：${inventory.reason ?? '格式不符'}`
    : inventory.status === 'unsupported' ? '表格文件不计数'
    : inventory.status === 'pending' ? '待计数（较早上传，下次读取时计数）'
    : '计数不可用：' + (inventory.reason ?? '原件未通过核验');
  return <span className={'wb-slot-count' + tone} title={(inventory.basis ?? '') + '。仅展示，不参与预检或分析。'}>
    <span className="wb-mono" aria-hidden="true">{inventory.unit === 'records' ? 'ROWS' : 'FRAMES'}</span>{text}
  </span>;
}

const NET_SLOTS = ['A', 'B', 'C', 'D'];
// Default execution budget; explicit engineering versions are bound server-side and may differ.
const NET_BUDGET = 16 * 1024 * 1024, CSV_BUDGET = 2 * 1024 * 1024;

function Meter({ label, used, budget }: { label: string; used: number; budget: number }) {
  const ratio = Math.min(1, used / budget), over = used > budget;
  return <div className={over ? 'wb-meter is-over' : 'wb-meter'}>
    <span>{label}</span>
    <span className="wb-meter-track" aria-hidden="true"><i style={{ width: (ratio * 100).toFixed(1) + '%' }} /></span>
    <span className="wb-mono">{bytes(used)} / {bytes(budget)}</span>
  </div>;
}

export function SourceSlots({ files, downloadHref, canEdit, busy, uploadRole, uploadFile, onRole, onFile, onUpload }: {
  files: SourceFile[];
  downloadHref: (file: SourceFile) => string;
  canEdit: boolean;
  busy: boolean;
  uploadRole: 'network' | 'process';
  uploadFile: File | null;
  onRole: (role: 'network' | 'process') => void;
  onFile: (file: File | null) => void;
  onUpload: (event: React.FormEvent) => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState<'' | 'network' | 'process' | 'any'>('');
  const [dropHint, setDropHint] = useState('');
  const hasFiles = (event: React.DragEvent) => Array.from(event.dataTransfer?.types ?? []).includes('Files');
  const roleFor = (name: string): 'network' | 'process' | '' => /\.(pcap|pcapng)$/i.test(name) ? 'network' : /\.(csv|xls|xlsx)$/i.test(name) ? 'process' : '';
  const onDragOver = (event: React.DragEvent) => {
    if (!canEdit || !hasFiles(event)) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = 'copy';
    const slot = (event.target as HTMLElement).closest<HTMLElement>('[data-drop-role]')?.dataset.dropRole as 'network' | 'process' | undefined;
    setDragging(slot ?? 'any');
  };
  const onDragLeave = (event: React.DragEvent) => {
    if (!(event.currentTarget as HTMLElement).contains(event.relatedTarget as Node | null)) setDragging('');
  };
  /** Dropping only stages the file in the upload form; the user still presses 上传并校验, so nothing is sent by a stray drop. */
  const onDrop = (event: React.DragEvent) => {
    if (!canEdit || !hasFiles(event)) return;
    event.preventDefault();
    setDragging('');
    const list = event.dataTransfer.files;
    const file = list?.[0];
    if (!file) return;
    const slot = (event.target as HTMLElement).closest<HTMLElement>('[data-drop-role]')?.dataset.dropRole as 'network' | 'process' | undefined;
    const role = roleFor(file.name) || slot || '';
    if (!role) { setDropHint(`无法从文件名判断角色：${file.name}。请先选择文件角色，再用“选择原始文件”。`); return; }
    if (slot && roleFor(file.name) && slot !== roleFor(file.name)) { setDropHint(`${file.name} 看起来是${role === 'network' ? '网络抓包' : '工艺记录'}，已按文件类型放入${role === 'network' ? '网络' : '工艺'}角色。`); }
    else setDropHint(list.length > 1 ? `一次只能暂存一个文件，已选择 ${file.name}。` : '');
    onRole(role);
    if (input.current) { try { const transfer = new DataTransfer(); transfer.items.add(file); input.current.files = transfer.files; } catch { /* older browsers: state still holds the file */ } }
    onFile(file);
  };
  const network = files.filter(file => file.role === 'network');
  const process = files.filter(file => file.role === 'process');
  const other = files.filter(file => file.role !== 'network' && file.role !== 'process');
  const netBytes = network.reduce((sum, file) => sum + (file.size_bytes || 0), 0);
  const csvBytes = process.reduce((sum, file) => sum + (file.size_bytes || 0), 0);
  const pick = (role: 'network' | 'process') => { onRole(role); window.setTimeout(() => input.current?.click(), 0); };
  const filled = (file: SourceFile, key: string) => <li key={file.id} className={'wb-slot' + (file.inventory ? ' has-count' : '')}>
    <span className="wb-slot-key" aria-hidden="true">{key}</span>
    <span className="wb-slot-name"><span className="sr-only">{file.role} · </span><span className="wb-mono">{file.filename ?? file.name}</span></span>
    <span className="wb-slot-size wb-mono">{bytes(file.size_bytes)}<span className="sr-only">（{file.size_bytes} 字节）</span></span>
    <span className="wb-slot-meta"><span aria-hidden="true">SHA-256 </span><code className="wb-slot-sha" title={file.sha256}>{file.sha256}</code></span>
    <a className="wb-slot-dl" href={downloadHref(file)} download>下载原件</a>
    <InventoryLine inventory={file.inventory} />
  </li>;
  const empty = (key: string, role: 'network' | 'process', hint: string, interactive = true) => <li key={key} className={'wb-slot is-empty' + (interactive && (dragging === role || dragging === 'any') ? ' is-drop' : '')} data-drop-role={canEdit && interactive ? role : undefined}>
    <span className="wb-slot-key" aria-hidden="true">{key}</span>
    {canEdit && interactive ? <button type="button" className="wb-slot-pick" onClick={() => pick(role)}>{hint}</button> : <span className="wb-slot-hint">{canEdit ? hint : '等待上传'}</span>}
  </li>;
  const overflow = network.slice(NET_SLOTS.length);
  return <section className={'wb-intake-panel' + (dragging ? ' is-dragging' : '')} id="wb-step-files" aria-label="原始文件" onDragOver={onDragOver} onDragLeave={onDragLeave} onDrop={onDrop}>
    <header className="wb-ip-head"><h2>原始文件</h2><span className="wb-ip-count wb-mono">网络 {network.length}/4 · 工艺 {process.length}/1</span></header>
    <ul className="wb-slots">
      {NET_SLOTS.map((slot, index) => network[index] ? filled(network[index], 'NET·' + slot) : empty('NET·' + slot, 'network', index === 0 ? '选择网络抓包 · .pcap .pcapng' : index === network.length ? '添加网络抓包（可选）' : '可选', index <= network.length))}
      {overflow.map(file => filled(file, 'NET·+'))}
      <li className="wb-slot-sep" aria-hidden="true" />
      {process[0] ? filled(process[0], 'PROC') : empty('PROC', 'process', '选择工艺记录 · .csv（Excel 仅为接收格式）')}
      {process.slice(1).map(file => filled(file, 'PROC+'))}
      {other.map(file => filled(file, file.role.slice(0, 5).toUpperCase()))}
    </ul>
    {canEdit && <p className="wb-drop-note" aria-live="polite">{dropHint || '可将 .pcap / .pcapng / .csv 拖到槽位上暂存，再按“上传并校验”。'}</p>}
    {(overflow.length > 0 || process.length > 1) && <p className="wb-ip-warn">超出双源运行要求：需要 1–4 个网络抓包与 1 个工艺 CSV。</p>}
    <div className="wb-meters">
      <Meter label="抓包合计" used={netBytes} budget={NET_BUDGET} />
      <Meter label="工艺 CSV" used={csvBytes} budget={CSV_BUDGET} />
      <p>默认执行预算；上传接收限额不等于执行限额。</p>
    </div>
    {canEdit && <form onSubmit={onUpload} className="wb-upload">
      <label>文件角色<select aria-label="文件角色" value={uploadRole} onChange={event => onRole(event.target.value as 'network' | 'process')}><option value="network">网络</option><option value="process">工艺</option></select></label>
      <label className="wb-upload-file">选择原始文件<input ref={input} aria-label="选择原始文件" type="file" required accept={uploadRole === 'network' ? '.pcap,.pcapng' : '.csv,.xls,.xlsx'} onChange={event => onFile(event.target.files?.[0] ?? null)} /></label>
      <button type="submit" className="wb-primary" disabled={busy || !uploadFile}>上传并校验</button>
      <p className="wb-upload-note">{uploadFile ? `${uploadFile.name} · ${bytes(uploadFile.size)} · 上传前在浏览器计算 SHA-256，服务端复核。` : '浏览器先计算 SHA-256，服务端再次复核；上传后需重新预检。'}</p>
    </form>}
  </section>;
}
