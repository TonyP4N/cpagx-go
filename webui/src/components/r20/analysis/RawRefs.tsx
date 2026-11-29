import React, { useState } from 'react';
import { Row } from '../analysisModel';
import { humanPairs, shortHash } from './EvidenceInspector';

/**
 * Readable cards for verified original records: slot, frame / record, column, file hash and a few
 * decoded fields. No JSON here, so a panel can keep exactly one full-record <pre> beside it.
 */
export function RawRefs({ rows, offset = 0, limit = 25 }: { rows: Row[]; offset?: number; limit?: number }) {
  const [note, setNote] = useState('');
  async function copy(sha: string) {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('clipboard_unavailable');
      await navigator.clipboard.writeText(sha); setNote('已复制文件哈希。');
    } catch { setNote('无法写入剪贴板。请从下方完整记录复制哈希。'); }
  }
  if (!rows.length) return <p className="wb-empty">本页没有已核验原件。</p>;
  return <div className="wb-raw-list">
    {note && <p role="status" className="text-xs">{note}</p>}
    {rows.slice(0, limit).map((row, index) => {
      const ref = row.source_ref ?? row.reference ?? {}, sha = (ref.file_sha256 ?? row.original?.sha256) as string | undefined;
      const pairs = humanPairs(row).filter(([key]) => !['来源槽', '帧', '记录', '列'].includes(key)).slice(0, 6);
      return <article className="wb-raw" key={index}>
        <header className="wb-raw-head">
          <span className="wb-mono wb-raw-slot">{ref.source_slot ?? (ref.frame_number != null ? 'NETWORK' : ref.record_number != null ? 'PROCESS' : 'SOURCE')}</span>
          <span className="wb-mono wb-faint">#{offset + index + 1}</span>
          {ref.frame_number != null && <span className="wb-mono">帧 {ref.frame_number}</span>}
          {ref.record_number != null && <span className="wb-mono">记录 {ref.record_number}</span>}
          {ref.column && <span className="wb-mono">列 {ref.column}</span>}
        </header>
        {sha && <p className="wb-raw-file"><span>SHA-256</span><code title={sha}>{shortHash(sha)}</code><button type="button" className="wb-raw-copy" onClick={() => void copy(sha)}>复制文件哈希</button></p>}
        {!!pairs.length && <dl className="wb-kv">{pairs.map(([key, value]) => <React.Fragment key={key}><dt>{key}</dt><dd className="break-all">{value}</dd></React.Fragment>)}</dl>}
      </article>;
    })}
    {rows.length > limit && <p className="wb-empty">此处列出前 {limit} 条；其余见下方完整记录。</p>}
  </div>;
}
