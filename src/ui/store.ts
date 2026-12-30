import { useSyncExternalStore } from 'react';
import seed from '../../shared/incidents.json';
import { analyze, recordFromAnalysis, KB } from '../engine';
import type { AnalysisResult, IncidentRecord } from '../engine';
import * as api from './api';
import type { LlmResult, Health } from './api';

export const SEED = seed as unknown as IncidentRecord[];
export type Route = 'home' | 'dashboard' | 'analyze' | 'network' | 'incidents' | 'history' | 'reports' | 'ask' | 'emergency' | 'settings';
export interface State {
  route: Route; history: AnalysisResult[]; analyst: IncidentRecord[]; currentId: string | null;
  health: Health | null; healthChecked: boolean; llm: Record<string, LlmResult | { error: string }>; toast: string | null;
  draft: string; selectedIncident: string | null; autorun: boolean;
}
const KEY = 'sentinel.v1';
function load(): Partial<State> {
  try { const raw = localStorage.getItem(KEY); if (!raw) return {}; const o = JSON.parse(raw); return { history: o.history ?? [], analyst: o.analyst ?? [], llm: o.llm ?? {} }; } catch { return {}; }
}
const ROUTES = ['home', 'dashboard', 'analyze', 'network', 'incidents', 'history', 'reports', 'ask', 'emergency', 'settings'];
// Phones start on the simple Home screen; desktops start on the Dashboard.
const startRoute = (): Route => { const h = location.hash.replace(/^#\//, ''); if (ROUTES.includes(h)) return h as Route; return typeof window !== 'undefined' && window.matchMedia('(max-width: 860px)').matches ? 'home' : 'dashboard'; };
let state: State = { route: startRoute(), history: [], analyst: [], currentId: null, health: null, healthChecked: false, llm: {}, toast: null, draft: '', selectedIncident: null, autorun: false, ...load() };
const subs = new Set<() => void>();
function persist() {
  try {
    const slim = state.history.slice(0, 60).map(r => ({ ...r, extraction: { ...r.extraction, entities: [], ambiguous: [], text: '' } }));
    localStorage.setItem(KEY, JSON.stringify({ history: slim, analyst: state.analyst, llm: state.llm }));
  } catch { /* storage full / disabled: the app still works for the session */ }
}
function set(p: Partial<State>, save = false) { state = { ...state, ...p }; if (save) persist(); subs.forEach(f => f()); }
export function useStore(): State { return useSyncExternalStore(f => (subs.add(f), () => subs.delete(f)), () => state); }
export const getState = () => state;
export const getDb = (): IncidentRecord[] => [...SEED, ...state.analyst];

let toastTimer: ReturnType<typeof setTimeout> | undefined;
export const actions = {
  go(route: Route) { set({ route }); location.hash = '#/' + route; },
  toast(msg: string) { set({ toast: msg }); clearTimeout(toastTimer); toastTimer = setTimeout(() => set({ toast: null }), 3200); },
  setDraft(draft: string) { set({ draft }); },
  demo(text: string) { set({ draft: text, route: 'analyze', autorun: true }); location.hash = '#/analyze'; },
  consumeAutorun() { if (state.autorun) set({ autorun: false }); },
  run(text: string): AnalysisResult {
    const r = analyze(text, getDb());
    set({ history: [r, ...state.history].slice(0, 200), currentId: r.id }, true);
    if (state.health?.ok) api.syncHistory(r).catch(() => {});
    return r;
  },
  open(id: string, route: Route = 'analyze') { set({ currentId: id, route }); location.hash = '#/' + route; },
  remove(id: string) { set({ history: state.history.filter(h => h.id !== id), currentId: state.currentId === id ? null : state.currentId }, true); },
  clearHistory() { set({ history: [], currentId: null, llm: {} }, true); },
  resetAnalyst() { set({ analyst: [] }, true); },
  addToCaseDb(r: AnalysisResult): string | null {
    const db = getDb(); const key = r.text.toLowerCase().replace(/\s+/g, ' ').trim();
    const dup = db.find(i => i.message.toLowerCase().replace(/\s+/g, ' ').trim() === key);
    if (dup) return `Already in the case database as ${dup.id}`;
    const n = state.analyst.length + 1; const id = `ANL-${new Date().getFullYear()}-${String(n).padStart(4, '0')}`;
    set({ analyst: [...state.analyst, recordFromAnalysis(r, id, new Date().toISOString().slice(0, 10))] }, true);
    return null;
  },
  selectIncident(id: string | null) { set({ selectedIncident: id }); },
  async checkBackend() { const h = await api.health(); set({ health: h, healthChecked: true }); },
  async runLlm(r: AnalysisResult) {
    set({ llm: { ...state.llm, [r.id]: { error: '__loading' } } });
    try { const res = await api.llmEnrich(r.original, { entities: r.entities.map(e => ({ type: e.type, value: e.value, raw: e.raw })), categories: Object.keys(KB.categories), baseCategory: r.category.primary.id }); set({ llm: { ...state.llm, [r.id]: res } }, true); }
    catch (e: any) { set({ llm: { ...state.llm, [r.id]: { error: String(e?.message || e) } } }); }
  },
};
export function syncRouteFromHash() {
  const h = location.hash.replace(/^#\//, '') as Route;
  if (ROUTES.includes(h) && h !== state.route) set({ route: h });
}
