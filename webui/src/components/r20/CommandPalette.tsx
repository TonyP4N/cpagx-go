import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';

export type PaletteCommand = {
  id: string;
  group: string;
  label: string;
  hint?: string;
  keywords?: string;
  shortcut?: string;
  disabled?: boolean;
  perform: () => void;
};

const MAX_RESULTS = 60;

function matches(command: PaletteCommand, terms: string[]) {
  if (!terms.length) return true;
  const haystack = [command.group, command.label, command.hint, command.keywords].filter(Boolean).join(' ').toLowerCase();
  return terms.every(term => haystack.includes(term));
}

/** ⌘K / Ctrl+K jump list: views, datasets, runs and shell actions. Keyboard: ↑/↓ move, Enter runs, Esc closes. */
export function CommandPalette({ open, commands, onClose }: { open: boolean; commands: PaletteCommand[]; onClose: () => void }) {
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const restore = useRef<HTMLElement | null>(null);

  // Layout effect so the field has focus before the next keystroke: people type straight after ⌘K.
  useLayoutEffect(() => {
    if (!open) return;
    restore.current = document.activeElement as HTMLElement | null;
    setQuery(''); setActive(0);
    input.current?.focus();
    return () => {
      const target = restore.current;
      if (target && document.contains(target)) target.focus();
    };
  }, [open]);

  const results = useMemo(() => {
    const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return commands.filter(command => !command.disabled && matches(command, terms)).slice(0, MAX_RESULTS);
  }, [commands, query]);

  useEffect(() => { setActive(0); }, [query]);
  useEffect(() => {
    list.current?.querySelector<HTMLElement>(`[data-index="${active}"]`)?.scrollIntoView({ block: 'nearest' });
  }, [active]);

  if (!open) return null;

  function run(command?: PaletteCommand) {
    if (!command) return;
    onClose();
    // Let the dialog unmount and focus return before the command moves focus itself.
    window.setTimeout(command.perform, 0);
  }

  function onKeyDown(event: React.KeyboardEvent) {
    // While an IME is composing (e.g. Chinese input), Enter and arrows belong to the IME, not the palette.
    if (event.nativeEvent.isComposing || event.keyCode === 229) return;
    if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); onClose(); return; }
    if (event.key === 'ArrowDown') { event.preventDefault(); setActive(value => results.length ? (value + 1) % results.length : 0); return; }
    if (event.key === 'ArrowUp') { event.preventDefault(); setActive(value => results.length ? (value - 1 + results.length) % results.length : 0); return; }
    if (event.key === 'Home' && event.ctrlKey) { event.preventDefault(); setActive(0); return; }
    if (event.key === 'End' && event.ctrlKey) { event.preventDefault(); setActive(Math.max(0, results.length - 1)); return; }
    if (event.key === 'Enter') { event.preventDefault(); run(results[active]); return; }
    if (event.key === 'Tab') event.preventDefault(); // focus stays in the dialog
  }

  let lastGroup = '';
  return <div className="wb-palette-scrim" onMouseDown={event => { if (event.target === event.currentTarget) onClose(); }}>
    <div className="wb-palette" role="dialog" aria-modal="true" aria-label="命令面板" onKeyDown={onKeyDown}>
      <div className="wb-palette-field">
        <span className="wb-palette-prompt" aria-hidden="true">›</span>
        <input ref={input} value={query} onChange={event => setQuery(event.target.value)} placeholder="跳转到视图、数据集、运行或操作…"
          role="combobox" aria-expanded="true" aria-controls="wb-palette-list" aria-autocomplete="list" aria-label="搜索命令"
          aria-activedescendant={results[active] ? 'wb-palette-' + active : undefined} autoComplete="off" spellCheck={false} />
        <kbd aria-hidden="true">Esc</kbd>
      </div>
      <ul ref={list} id="wb-palette-list" role="listbox" aria-label="命令" className="wb-palette-list">
        {results.map((command, index) => {
          const header = command.group !== lastGroup ? command.group : '';
          lastGroup = command.group;
          return <li key={command.id} id={'wb-palette-' + index} data-index={index} role="option" aria-selected={index === active}
            className={index === active ? 'is-active' : undefined} onMouseMove={() => setActive(index)} onClick={() => run(command)}>
            {header && <span className="wb-palette-group" aria-hidden="true">{header}</span>}
            <span className="wb-palette-row">
              <span className="wb-palette-label">{command.label}</span>
              {command.hint && <span className="wb-palette-hint">{command.hint}</span>}
              {command.shortcut && <kbd aria-hidden="true">{command.shortcut}</kbd>}
            </span>
          </li>;
        })}
        {!results.length && <li className="wb-palette-empty" role="presentation">没有匹配项。可以按名称、批次、运行 ID 或状态搜索。</li>}
      </ul>
      <p className="wb-palette-foot" aria-hidden="true"><span>↑↓ 选择</span><span>Enter 执行</span><span>Esc 关闭</span></p>
    </div>
  </div>;
}
