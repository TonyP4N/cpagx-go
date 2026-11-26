import React, { useCallback, useEffect, useState } from 'react';
import { Section, sections } from './navigation';
import { ContextRun } from './ContextBar';
import { CommandPalette, PaletteCommand } from './CommandPalette';
import { DatasetDrawer } from './DatasetDrawer';
import { NavRail, shortcuts } from './NavRail';
import { StatusBar } from './StatusBar';
import { useTheme } from './theme';
import { TopBar } from './TopBar';

export function WorkbenchShell({
  user,
  busy,
  view,
  onLogout,
  datasetId,
  linkDataset,
  linkRun,
  datasetName,
  configLabel,
  run,
  phaseLabel,
  onNavigate,
  onOpenTasks,
  onClearRun,
  onCopyRun,
  onCopyLink,
  directory,
  commands = [],
  children,
}: {
  user: { username: string; role: string } | null;
  busy: boolean;
  view: Section;
  onLogout: () => void;
  datasetId?: string;
  linkDataset?: string;
  linkRun?: string;
  datasetName: string;
  datasetDetail?: string;
  configLabel: string;
  configDetail?: string;
  configTitle?: string;
  run: ContextRun | null;
  phaseLabel: string;
  onNavigate: (view: Section) => void;
  onOpenTasks: () => void;
  onClearRun: () => void;
  onCopyRun: () => void;
  onCopyLink: () => void;
  directory: React.ReactNode;
  commands?: PaletteCommand[];
  children: React.ReactNode;
}) {
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [viewCommands, setViewCommands] = useState<Record<string, PaletteCommand[]>>({});
  useEffect(() => {
    // Views (analysis, replay…) register their own palette entries while mounted.
    const onCommands = (event: Event) => {
      const detail = (event as CustomEvent<{ source: string; commands: PaletteCommand[] }>).detail;
      if (detail?.source) setViewCommands(previous => ({ ...previous, [detail.source]: Array.isArray(detail.commands) ? detail.commands : [] }));
    };
    window.addEventListener('wb-palette-commands', onCommands);
    return () => window.removeEventListener('wb-palette-commands', onCommands);
  }, []);
  const [navCollapsed, setNavCollapsed] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [boundaryOpen, setBoundaryOpen] = useState(false);
  const [entering, setEntering] = useState(false);
  const [theme, toggleTheme] = useTheme();
  const closeDrawer = useCallback(() => {
    setDrawerOpen(false);
    document.getElementById('wb-open-dataset')?.focus();
  }, []);
  useEffect(() => {
    try { setNavCollapsed(window.localStorage.getItem('wb-nav-collapsed') === '1'); } catch { /* storage may be blocked */ }
  }, []);
  useEffect(() => {
    setEntering(true);
    const timer = window.setTimeout(() => setEntering(false), 240);
    return () => window.clearTimeout(timer);
  }, [view]);
  useEffect(() => { setDrawerOpen(false); }, [view, user?.username]);
  useEffect(() => { if (!user) setPaletteOpen(false); }, [user]);
  useEffect(() => {
    const open = () => setDrawerOpen(true);
    document.addEventListener('wb-open-datasets', open);
    return () => document.removeEventListener('wb-open-datasets', open);
  }, []);
  useEffect(() => {
    const editable = (target: EventTarget | null) => Boolean((target as HTMLElement | null)?.closest('input, textarea, select, [contenteditable="true"]'));
    const onKey = (event: KeyboardEvent) => {
      if (user && (event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setPaletteOpen(value => !value);
        return;
      }
      if (document.querySelector('.wb-palette')) return;
      if (editable(event.target) && event.key !== 'Escape') return;
      if (user && !event.metaKey && !event.ctrlKey && !event.altKey && !event.shiftKey && /^[1-5]$/.test(event.key)) {
        const target = (Object.keys(shortcuts) as Section[]).find(key => shortcuts[key] === event.key);
        if (target && target !== view) { event.preventDefault(); onNavigate(target); }
        return;
      }
      if (event.key === '/') {
        const field = view === 'analysis' ? document.querySelector<HTMLElement>('input[name="analysis-query"]') : view === 'replay' ? document.querySelector<HTMLElement>('input[name="replay-snapshot"]') : null;
        if (!field) return;
        event.preventDefault();
        field.focus();
        return;
      }
      if (event.key !== 'Escape') return;
      const drawer = document.querySelector<HTMLElement>('[data-wb-drawer][data-open="true"]');
      if (drawer) {
        event.preventDefault();
        drawer.dispatchEvent(new Event('wb-close'));
        if (drawer.dataset.wbDrawer === 'datasets') document.getElementById('wb-open-dataset')?.focus();
        return;
      }
      if (boundaryOpen) { event.preventDefault(); setBoundaryOpen(false); document.getElementById('wb-boundary-toggle')?.focus(); return; }
      document.dispatchEvent(new Event('wb-clear-selection'));
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [view, boundaryOpen, user, onNavigate]);
  function toggleNav() {
    setNavCollapsed(value => {
      const next = !value;
      try { window.localStorage.setItem('wb-nav-collapsed', next ? '1' : '0'); } catch { /* ignore */ }
      return next;
    });
  }
  const isAdmin = user?.role === 'admin';
  const paletteCommands: PaletteCommand[] = [
    ...(Object.keys(sections) as Section[]).filter(key => key !== 'access' || isAdmin).map(key => ({
      id: 'view:' + key, group: '视图', label: sections[key], hint: key === view ? '当前' : undefined, keywords: key, shortcut: shortcuts[key], perform: () => onNavigate(key),
    })),
    ...commands,
    ...Object.values(viewCommands).flat(),
    { id: 'act:datasets', group: '操作', label: '打开数据目录', keywords: 'dataset drawer', perform: () => setDrawerOpen(true) },
    { id: 'act:link', group: '操作', label: '复制当前工作台链接', keywords: 'copy link url 深链', perform: onCopyLink },
    { id: 'act:copy-run', group: '操作', label: '复制运行标识', hint: run?.id, keywords: 'copy run id', disabled: !run, perform: onCopyRun },
    { id: 'act:clear-run', group: '操作', label: '清除当前运行', keywords: 'clear run 清运行', disabled: !run, perform: onClearRun },
    { id: 'act:theme', group: '操作', label: theme === 'light' ? '切换为深色主题' : '切换为浅色主题', keywords: 'theme dark light 主题', perform: toggleTheme },
    { id: 'act:boundary', group: '操作', label: boundaryOpen ? '收起判读边界' : '查看判读边界', keywords: 'boundary 边界', perform: () => setBoundaryOpen(value => !value) },
    { id: 'act:nav', group: '操作', label: navCollapsed ? '展开导航' : '收起导航', keywords: 'nav rail sidebar', perform: toggleNav },
  ];
  return <div className="wb-app">
    <TopBar user={user} busy={busy} datasetName={datasetName} configLabel={configLabel} run={run} phaseLabel={phaseLabel} boundaryOpen={boundaryOpen} theme={theme} onToggleTheme={toggleTheme} onLogout={onLogout} onOpenDatasets={() => setDrawerOpen(true)} onOpenTasks={onOpenTasks} onClearRun={onClearRun} onCopyRun={onCopyRun} onCopyLink={onCopyLink} onToggleBoundary={() => setBoundaryOpen(value => !value)} onOpenPalette={() => setPaletteOpen(true)} />
    {boundaryOpen && <div className="wb-boundary" role="region" aria-label="研究范围说明" data-wb-boundary="true" data-open="true">
      <p>研究判读边界 · 任务完成表示软件执行成功。协议响应与工艺观测分别取证。协议响应不证明物理成功；时间接近不证明因果；候选关系保留支持、反证与未知，不证明攻击。物理效果需独立核验。</p>
    </div>}
    <div className={!user ? 'wb-frame is-login' : navCollapsed ? 'wb-frame is-nav-collapsed' : 'wb-frame'}>
      {user && <NavRail view={view} collapsed={navCollapsed} admin={user.role === 'admin'} datasetId={linkDataset || datasetId} runId={linkRun || run?.id} onNavigate={onNavigate} onToggle={toggleNav} />}
      <main id="wb-main" tabIndex={-1} data-view={view} className={entering ? 'wb-main is-entering' : 'wb-main'}>{children}</main>
    </div>
    <StatusBar />
    {user && <CommandPalette open={paletteOpen} commands={paletteCommands} onClose={() => setPaletteOpen(false)} />}
    {user && <DatasetDrawer open={drawerOpen} onClose={closeDrawer}>{directory}</DatasetDrawer>}
  </div>;
}
