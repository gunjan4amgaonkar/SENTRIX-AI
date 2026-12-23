// Light / dark theme: stored in localStorage, applied as <html data-theme>, defaults to dark.
import { useSyncExternalStore } from 'react';
export type Theme = 'dark' | 'light';
const KEY = 'sx-theme';
const read = (): Theme => { try { return localStorage.getItem(KEY) === 'light' ? 'light' : 'dark'; } catch { return 'dark'; } };
let theme: Theme = read();
const subs = new Set<() => void>();
function apply() {
  document.documentElement.dataset.theme = theme;
  document.querySelector('meta[name="color-scheme"]')?.setAttribute('content', theme);
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', theme === 'light' ? '#f4f6fb' : '#12123a');
}
export function toggleTheme() { theme = theme === 'dark' ? 'light' : 'dark'; try { localStorage.setItem(KEY, theme); } catch { /* ignore */ } apply(); subs.forEach(f => f()); }
export const useTheme = () => useSyncExternalStore(f => { subs.add(f); return () => { subs.delete(f); }; }, () => theme);
apply();
