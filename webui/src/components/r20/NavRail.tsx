import React from 'react';
import { Icon } from './icons';
import { Section, sections, workbenchURL } from './navigation';

export const shortcuts: Partial<Record<Section, string>> = {
  datasets: '1',
  tasks: '2',
  analysis: '3',
  replay: '4',
  evaluation: '5',
};

export function NavRail({
  view,
  collapsed,
  admin,
  datasetId,
  runId,
  onNavigate,
  onToggle,
}: {
  view: Section;
  collapsed: boolean;
  admin: boolean;
  datasetId?: string;
  runId?: string;
  onNavigate: (view: Section) => void;
  onToggle: () => void;
}) {
  const keys = (Object.keys(sections) as Section[]).filter(key => key !== 'access' || admin);
  return <nav className={collapsed ? 'wb-navrail is-collapsed' : 'wb-navrail'} aria-label="工作区导航">
    {keys.map(key => <a key={key} href={workbenchURL(key, datasetId, runId)} data-section={key} aria-current={key === view ? 'page' : undefined} title={shortcuts[key] ? `${sections[key]}（${shortcuts[key]}）` : sections[key]} onClick={event => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      onNavigate(key);
    }}><Icon name={key} className="wb-nav-mark" /><span className="wb-nav-label">{sections[key]}</span>{shortcuts[key] && <kbd className="wb-nav-key" aria-hidden="true">{shortcuts[key]}</kbd>}</a>)}
    <button type="button" className="wb-nav-pin" aria-pressed={collapsed} onClick={onToggle}><Icon name={collapsed ? 'expand' : 'collapse'} /><span className="wb-nav-label">{collapsed ? '展开导航' : '收起导航'}</span></button>
  </nav>;
}
