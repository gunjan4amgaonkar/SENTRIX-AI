// Optional backend (Python). The in-browser engine never needs it; the backend adds persistence + Level-2 LLM.
import type { AnalysisResult } from '../engine';
export interface Health { ok: boolean; mode?: string; engine_version?: string; llm?: { configured: boolean; provider: string | null; model: string | null }; stored_analyses?: number }
export interface LlmEntity { type: string; value: string; reason: string; verbatim: boolean }
export interface LlmResult {
  engine: string; provider: string; model: string;
  contextual_entities: LlmEntity[]; ambiguous_resolutions: { raw: string; interpretation: string; confidence: number }[];
  suggested_category: string | null; category_agrees: boolean | null; contextual_risks: string[]; rationale: string;
  rejected: { value: string; why: string }[]; disclaimer: string;
}
async function j<T>(url: string, init?: RequestInit, ms = 20000): Promise<T> {
  const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), ms);
  try { const r = await fetch(url, { ...init, signal: ctl.signal, headers: { 'content-type': 'application/json' } }); const body = await r.json().catch(() => ({})); if (!r.ok) throw new Error((body as any).detail || (body as any).error || `HTTP ${r.status}`); return body as T; }
  finally { clearTimeout(t); }
}
export async function health(): Promise<Health> { try { return { ...(await j<any>('/api/health', undefined, 2500)), ok: true }; } catch { return { ok: false }; } }
export interface EnrichContext { entities: { type: string; value: string; raw: string }[]; categories: string[]; baseCategory: string }
export const llmEnrich = (text: string, ctx?: EnrichContext) => j<LlmResult>('/api/llm/enrich', { method: 'POST', body: JSON.stringify({ text, ...ctx }) }, 60000);
export const syncHistory = (r: AnalysisResult) => j('/api/history', { method: 'POST', body: JSON.stringify({ id: r.id, text: r.original, result: slim(r) }) }, 4000);
const slim = (r: AnalysisResult) => ({ id: r.id, severity: r.score.severity, score: r.score.total, category: r.category.primary.id, entities: r.entities.map(e => ({ type: e.type, value: e.value })), matches: r.matches.map(m => ({ id: m.incident.id, confidence: m.confidence, kind: m.kind })) });
export const llmOcr = (image: string, mime: string) => j<{ text: string; provider: string; model: string }>('/api/llm/ocr', { method: 'POST', body: JSON.stringify({ image, mime }) }, 60000);
