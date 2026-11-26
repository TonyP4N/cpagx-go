import { useCallback, useEffect, useState } from 'react';

export type Theme = 'dark' | 'light';

/** Dark is the control-room default; light is for daylight rooms, printing and papers. Stored per browser only. */
export function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>('dark');
  useEffect(() => {
    setTheme(document.documentElement.dataset.theme === 'light' ? 'light' : 'dark');
  }, []);
  const toggle = useCallback(() => {
    setTheme(current => {
      const next: Theme = current === 'light' ? 'dark' : 'light';
      document.documentElement.dataset.theme = next;
      try { window.localStorage.setItem('wb-theme', next); } catch { /* storage may be blocked */ }
      document.dispatchEvent(new Event('wb-theme-change'));
      return next;
    });
  }, []);
  return [theme, toggle];
}
