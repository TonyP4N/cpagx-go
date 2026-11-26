import React from 'react';

type Dataset = { id: string; name: string; source_kind: 'synthetic' | 'real'; verification_status?: string; source?: string; batch?: string; authorization_ref?: string; access?: string };

/** One dense band instead of a card: identity, source nature and access at a glance. */
export function DatasetSummary({ dataset, role }: { dataset: Dataset; role: string }) {
  const real = dataset.source_kind === 'real';
  return <section className="wb-ds" id="wb-step-overview" aria-label="数据集详情">
    <div className="wb-ds-title">
      <h2>{dataset.name}</h2>
      <span className={real ? 'wb-tag wb-tag-warn' : 'wb-tag'}>{real ? '真实来源 · 待核验' : '合成数据'}</span>
    </div>
    <dl className="wb-ds-facts">
      <div><dt>来源类型 / 状态</dt><dd>{dataset.source_kind} / {dataset.verification_status ?? '待核验'}</dd></div>
      <div><dt>访问权限</dt><dd>{dataset.access ?? role}</dd></div>
      <div><dt>来源 / 批次</dt><dd>{dataset.source || '未提供'} / {dataset.batch || '未提供'}</dd></div>
      <div><dt>授权依据引用</dt><dd className="wb-mono">{dataset.authorization_ref || '未提供'}</dd></div>
      <div><dt>ID</dt><dd className="wb-mono">{dataset.id}</dd></div>
    </dl>
  </section>;
}
