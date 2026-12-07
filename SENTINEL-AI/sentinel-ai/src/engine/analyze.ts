import { ENGINE_VERSION, KB } from './knowledge';
import { extract, MAX_INPUT } from './extract';
import { detectIndicators, computeScore, classify, buildExplanation, recommend } from './score';
import { buildDna, matchAgainstDb, computeClusters, keysOf, connectionSummary } from './intel';
import type { AnalysisResult, IncidentRecord, Severity } from './types';

export const MIN_INPUT = 8;
export function validateInput(text: string): { ok: boolean; error?: string; warning?: string } {
  const t = text.trim();
  if (!t) return { ok: false, error: 'Paste a suspicious message, email, or URL to analyze.' };
  if (t.length < MIN_INPUT) return { ok: false, error: `Evidence is too short to analyze (minimum ${MIN_INPUT} characters).` };
  if (text.length > MAX_INPUT) return { ok: true, warning: `Input exceeds ${MAX_INPUT.toLocaleString()} characters — only the first ${MAX_INPUT.toLocaleString()} will be analyzed.` };
  return { ok: true };
}

let seq = 0;
function newId(now: Date): string {
  const d = now.toISOString().slice(0, 10).replace(/-/g, '');
  return `EV-${d}-${(now.getTime() % 1e6).toString(36).toUpperCase()}${(seq++).toString(36).toUpperCase()}`;
}

export interface AnalyzeOptions { id?: string; now?: Date; engineMode?: 'deterministic-in-browser' | 'deterministic-server' }
export function analyze(input: string, db: IncidentRecord[], opts: AnalyzeOptions = {}): AnalysisResult {
  const now = opts.now ?? new Date();
  const ex = extract(input);
  const { hits, otpWarning } = detectIndicators(ex);
  let score = computeScore(ex, hits, otpWarning);
  let cat = classify(ex, hits, score.total);
  let dna = buildDna(hits, ex.entities, cat.primary.id);
  let m = matchAgainstDb(ex, hits, cat.primary.id, dna, db);
  score = computeScore(ex, hits, otpWarning, m.matches);
  const cat2 = classify(ex, hits, score.total);
  if (cat2.primary.id !== cat.primary.id) { cat = cat2; dna = buildDna(hits, ex.entities, cat.primary.id); m = matchAgainstDb(ex, hits, cat.primary.id, dna, db); score = computeScore(ex, hits, otpWarning, m.matches); }
  else cat = cat2;
  const clusters = computeClusters(db);
  const matchedIds = new Set(m.matches.filter(x => x.kind === 'identifier').map(x => x.incident.id));
  const clusterIds = clusters.filter(c => c.incidentIds.some(i => matchedIds.has(i))).map(c => c.id);
  const explanation = buildExplanation(hits, score, cat.primary.label);
  const conn = connectionSummary(m.matches);
  if (conn) explanation.push(conn);
  return {
    id: opts.id ?? newId(now), createdAt: now.toISOString(), text: ex.text, original: input.length > MAX_INPUT ? input.slice(0, MAX_INPUT) : input,
    engine: { name: 'SENTINEL deterministic engine', version: ENGINE_VERSION, mode: opts.engineMode ?? 'deterministic-in-browser' },
    extraction: ex, entities: ex.entities, ambiguous: ex.ambiguous, indicators: hits, score, category: cat,
    matches: m.matches, entityHistory: m.entityHistory, matchWarnings: m.warnings, dna, duplicateOf: m.duplicateOf, clusterIds,
    explanation, recommendations: recommend(ex, cat.primary.id),
  };
}

/** Turn a message into a case-database record (used to build the seed DB and to add analyst records). */
export function makeRecord(id: string, message: string, date: string, origin: 'synthetic' | 'analyst' = 'synthetic'): IncidentRecord {
  const ex = extract(message); const { hits, otpWarning } = detectIndicators(ex);
  const score = computeScore(ex, hits, otpWarning); const cat = classify(ex, hits, score.total);
  return { id, category: cat.primary.id, date, severity: score.severity as Severity, message: ex.text, entities: keysOf(ex.entities), indicators: hits.map(h => h.id), dna: buildDna(hits, ex.entities, cat.primary.id), origin, score: score.total };
}
export function recordFromAnalysis(a: AnalysisResult, id: string, date: string): IncidentRecord {
  return { id, category: a.category.primary.id, date, severity: a.score.severity, message: a.text, entities: keysOf(a.entities), indicators: a.indicators.map(h => h.id), dna: a.dna, origin: 'analyst', score: a.score.total };
}
export { KB };
