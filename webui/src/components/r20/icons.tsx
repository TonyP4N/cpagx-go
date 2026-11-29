import React from 'react';

/** 16px line icons. Decorative only: every use sits next to a text label. */
const paths: Record<string, React.ReactNode> = {
  datasets: <path d="M2.5 3.5h11M2.5 8h11M2.5 12.5h7" />,
  tasks: <><rect x="2.5" y="2.5" width="11" height="11" /><path d="M5.5 6h5M5.5 9.5h3" /></>,
  analysis: <path d="M2 4h12M2 12h12M6 4v8M10 4l-2 8" />,
  replay: <path d="M2 8h12M5 5v6M8.5 6v4M12 4v8" />,
  evaluation: <path d="M3.5 13V8.5M7.5 13V4M11.5 13V9.5M2 13.5h12" />,
  access: <><circle cx="8" cy="6" r="2.75" /><path d="M3 14c.9-2.7 2.8-4 5-4s4.1 1.3 5 4" /></>,
  sun: <><circle cx="8" cy="8" r="3" /><path d="M8 1.5v1.8M8 12.7v1.8M1.5 8h1.8M12.7 8h1.8M3.4 3.4l1.3 1.3M11.3 11.3l1.3 1.3M3.4 12.6l1.3-1.3M11.3 4.7l1.3-1.3" /></>,
  moon: <path d="M13 9.8A5.5 5.5 0 0 1 6.2 3a5.5 5.5 0 1 0 6.8 6.8z" />,
  collapse: <path d="M10 4l-4 4 4 4" />,
  expand: <path d="M6 4l4 4-4 4" />,
  caret: <path d="M4.5 6.5L8 10l3.5-3.5" />,
  search: <><circle cx="7" cy="7" r="4.25" /><path d="M10.2 10.2L14 14" /></>,
  more: <path d="M3.5 8h.01M8 8h.01M12.5 8h.01" strokeWidth="2.4" strokeLinecap="square" />,
};

export function Icon({ name, className }: { name: keyof typeof paths | string; className?: string }) {
  return <svg className={className ? 'wb-icon ' + className : 'wb-icon'} viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true" focusable="false">{paths[name]}</svg>;
}

/** Brand mark: the network lane above, the process lane below, a candidate link between them. */
export function BrandMark() {
  return <svg className="wb-mark-svg" viewBox="0 0 18 18" width="18" height="18" aria-hidden="true" focusable="false">
    <rect x="1" y="2" width="16" height="3" fill="var(--net)" />
    <rect x="1" y="13" width="16" height="3" fill="var(--change)" />
    <rect x="8" y="5" width="2" height="8" fill="var(--accent)" />
  </svg>;
}
