/**
 * Cross-incident intelligence + the signature feature: SCAM DNA NETWORK.
 *
 *  - buildDna():          identifier-free "genome" of a scam (Lure/Pressure/Payment/Delivery/Impersonation)
 *  - matchAgainstDb():    transparent noisy-OR confidence from real set intersections — nothing is invented
 *  - computeClusters():   campaign clusters (union-find over strong shared identifiers)
 *  - investigatorLeads(): pivot identifiers that tie several incidents/categories together
 *  - buildGraph():        node/edge model for the interactive network view
 */
import { KB, FREEMAIL_SET } from './knowledge';
import { extract, defang } from './extract';
import type { Entity, EntityType, IndicatorHit, Dna, DnaGene, IncidentRecord, IncidentMatch, SharedIdentifier, EntityHistory, ExtractionResult, Severity } from './types';

export const MATCH_TYPES: EntityType[] = ['phone', 'email', 'upi', 'bank_account', 'ifsc', 'url', 'short_url', 'domain', 'ip'];
export const TYPE_LABEL: Record<EntityType, string> = { phone: 'phone number', email: 'email address', upi: 'UPI handle', bank_account: 'bank account number', ifsc: 'IFSC code', domain: 'domain', url: 'URL', short_url: 'shortened URL', ip: 'IP address', org: 'impersonated organisation' };
const noun = (cat: string) => (KB.categories[cat] as any)?.noun ?? cat;

export function displayOf(type: EntityType, value: string): string {
  if (type === 'domain' || type === 'url' || type === 'short_url' || type === 'ip' || type === 'email') return defang(value);
  if (type === 'phone' && /^\+91[6-9]\d{9}$/.test(value)) return `+91 ${value.slice(3, 8)} ${value.slice(8)}`;
  if (type === 'bank_account') return value.replace(/(.{4})/g, '$1 ').trim();
  return value;
}
export const keysOf = (ents: Entity[]): Partial<Record<EntityType, string[]>> => {
  const o: Partial<Record<EntityType, string[]>> = {};
  for (const e of ents) (o[e.type] ||= []).push(e.value);
  return o;
};

// ---- DNA --------------------------------------------------------------------
function fnv1a(s: string): number { let h = 0x811c9dc5; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; } return h >>> 0; }
export function buildDna(hits: IndicatorHit[], ents: Entity[], categoryId: string): Dna {
  const has = (id: string) => hits.some(h => h.id === id);
  const t = (x: EntityType) => ents.some(e => e.type === x);
  const lure = (KB.categories[categoryId] as any).short as string;
  const pressure = has('GOVT_LEGAL_THREAT') ? 'LEGAL-THREAT' : has('ELECTRICITY_DISCONNECTION') || has('ACCOUNT_SUSPENSION') ? 'SERVICE-CUTOFF' : has('URGENCY') ? 'TIME-PRESSURE' : 'NONE';
  const payment = t('upi') && (has('UPI_PAYMENT_REQUEST') || has('ADVANCE_FEE')) ? 'UPI-TRANSFER' : t('bank_account') ? 'BANK-TRANSFER' : has('REMOTE_ACCESS') ? 'REMOTE-CONTROL' : has('OTP_REQUEST') ? 'OTP-HARVEST' : has('UPI_PAYMENT_REQUEST') ? 'UPI-TRANSFER' : 'NONE';
  const delivery = has('APK_FILE') ? 'APK-SIDELOAD' : t('short_url') ? 'SHORT-LINK' : t('url') || t('domain') ? 'WEB-LINK' : t('phone') && has('FAKE_SUPPORT') ? 'CALLBACK' : t('email') ? 'EMAIL-CHANNEL' : 'NONE';
  const imp = [...new Set(ents.filter(e => e.type === 'org').map(e => e.meta.cat.toUpperCase()))].sort().join('+') || 'NONE';
  const genes: DnaGene[] = [
    { gene: 'Lure', value: lure, label: KB.categories[categoryId].label },
    { gene: 'Pressure', value: pressure, label: pressure },
    { gene: 'Payment', value: payment, label: payment },
    { gene: 'Delivery', value: delivery, label: delivery },
    { gene: 'Impersonation', value: imp, label: imp },
  ];
  const h = fnv1a(genes.map(g => g.value).join('|')).toString(16).padStart(8, '0').toUpperCase();
  return { code: `SDNA-${h.slice(0, 4)}-${h.slice(4)}`, genes };
}
export const dnaSimilarity = (a: Dna, b: Dna) => a.genes.filter((g, i) => g.value === b.genes[i].value).length / a.genes.length;

// ---- template similarity ----------------------------------------------------
function shingles(text: string, ents: Entity[]): Set<string> {
  let t = text; const spans = ents.flatMap(e => e.spans.map(s => ({ s, tag: e.type }))).sort((a, b) => b.s[0] - a.s[0]);
  for (const { s, tag } of spans) t = t.slice(0, s[0]) + ` <${tag}> ` + t.slice(s[1]);
  const toks = t.toLowerCase().replace(/\d[\d,.]*/g, ' <n> ').replace(/[^a-z<>\s]/g, ' ').split(/\s+/).filter(Boolean);
  const out = new Set<string>(); for (let i = 0; i + 2 < toks.length; i++) out.add(toks.slice(i, i + 3).join(' '));
  return out;
}
const jaccard = <T,>(a: Set<T>, b: Set<T>) => { if (!a.size || !b.size) return 0; let i = 0; for (const x of a) if (b.has(x)) i++; return i / (a.size + b.size - i); };
const shingleCache = new Map<string, Set<string>>();
function incidentShingles(inc: IncidentRecord): Set<string> {
  const k = inc.id + '|' + inc.message.length; let s = shingleCache.get(k);
  if (!s) { const ex = extract(inc.message); s = shingles(ex.text, ex.entities); shingleCache.set(k, s); }
  return s;
}
const normMsg = (s: string) => s.toLowerCase().replace(/\s+/g, ' ').trim();

// ---- matching ---------------------------------------------------------------
export interface MatchOutput { matches: IncidentMatch[]; entityHistory: EntityHistory[]; warnings: string[]; duplicateOf: string | null }
export function matchAgainstDb(ex: ExtractionResult, hits: IndicatorHit[], categoryId: string, dna: Dna, db: IncidentRecord[]): MatchOutput {
  const cur = ex.entities.filter(e => MATCH_TYPES.includes(e.type));
  const myShingles = shingles(ex.text, ex.entities);
  const myInd = new Set(hits.map(h => h.id));
  const W = KB.match_weights as Record<string, number>;
  const matches: IncidentMatch[] = [];
  for (const inc of db) {
    const shared: SharedIdentifier[] = [];
    for (const e of cur) if ((inc.entities[e.type] || []).includes(e.value)) shared.push({ type: e.type, value: e.value, display: e.display, weight: W[e.type] ?? 0.4, generic: e.type === 'ifsc' || (e.type === 'domain' && FREEMAIL_SET.has(e.value)) });
    const tpl = jaccard(myShingles, incidentShingles(inc));
    const incInd = new Set(inc.indicators); const ov = jaccard(myInd, incInd);
    const sameCat = inc.category === categoryId && categoryId !== 'none';
    const sameDna = inc.dna.code === dna.code;
    const breakdown: { label: string; weight: number }[] = shared.map(s => ({ label: `Shared ${TYPE_LABEL[s.type]}: ${s.display}`, weight: s.generic ? Math.min(s.weight, 0.1) : s.weight }));
    if (tpl >= 0.25) breakdown.push({ label: `Message-template similarity ${Math.round(tpl * 100)}%`, weight: +(0.55 * tpl).toFixed(2) });
    if (sameDna && sameCat) breakdown.push({ label: `Identical scam DNA ${dna.code}`, weight: 0.2 });
    if (sameCat && ov > 0) breakdown.push({ label: `Same category, ${Math.round(ov * 100)}% indicator overlap`, weight: +(0.1 + 0.15 * ov).toFixed(2) });
    else if (!sameCat && ov >= 0.6) breakdown.push({ label: `${Math.round(ov * 100)}% indicator overlap (different category)`, weight: 0.08 });
    let miss = 1; for (const b of breakdown) miss *= 1 - b.weight;
    const confidence = Math.min(0.99, +(1 - miss).toFixed(2));
    const keep = shared.some(s => !s.generic) || (shared.length > 0 && confidence >= 0.3) || tpl >= 0.35 || confidence >= 0.45;
    if (!keep || confidence < 0.3) continue;
    const kind: 'identifier' | 'pattern' = shared.length ? 'identifier' : 'pattern';
    const kinds = [...new Set(shared.map(s => TYPE_LABEL[s.type]))];
    const explanation = kind === 'identifier'
      ? `Shares ${shared.length} digital identifier${shared.length > 1 ? 's' : ''} (${kinds.join(', ')}) with ${inc.id}, a reported ${noun(inc.category)} incident.`
      : `Pattern resemblance only — no shared identifiers. Same scam genome / template as ${inc.id}; treat as a weak lead.`;
    matches.push({ incident: inc, confidence, kind, shared, pattern: { sameCategory: sameCat, templateSimilarity: +tpl.toFixed(2), indicatorOverlap: +ov.toFixed(2), sameDna }, breakdown, explanation });
  }
  matches.sort((a, b) => (a.kind === b.kind ? b.confidence - a.confidence : a.kind === 'identifier' ? -1 : 1));

  // per-entity history ("This UPI handle appeared in 3 previous electricity scam reports")
  const entityHistory: EntityHistory[] = []; const warnings: string[] = [];
  for (const e of cur) {
    if (e.type === 'ifsc') continue;
    const inc = db.filter(i => (i.entities[e.type] || []).includes(e.value));
    if (!inc.length) continue;
    const cats = [...new Set(inc.map(i => i.category))];
    const ids = inc.map(i => i.id);
    const n = inc.length;
    const what = cats.length === 1 ? `${noun(cats[0])} report${n > 1 ? 's' : ''}` : `reports across ${cats.length} categories (${cats.map(noun).join(', ')})`;
    const warning = `Warning: This ${TYPE_LABEL[e.type]} appeared in ${n} previous ${what}.`;
    entityHistory.push({ entity: e, incidents: inc.map(i => ({ id: i.id, category: i.category, date: i.date })), warning });
    warnings.push(warning);
  }
  const key = normMsg(ex.text); const dup = db.find(i => normMsg(i.message) === key);
  return { matches, entityHistory, warnings, duplicateOf: dup ? dup.id : null };
}

export function connectionSummary(matches: IncidentMatch[]): string | null {
  const idm = matches.filter(m => m.kind === 'identifier'); if (!idm.length) return null;
  const ids = new Set<string>(); for (const m of idm) for (const s of m.shared) if (!s.generic) ids.add(`${s.type}:${s.value}`);
  const cats = [...new Set(idm.map(m => m.incident.category))];
  const what = cats.length === 1 ? `${noun(cats[0])} incidents` : `incidents across ${cats.length} categories (${cats.map(noun).join(', ')})`;
  return `Potential connection detected: This message shares ${ids.size} digital identifier${ids.size === 1 ? '' : 's'} with ${idm.length} previously reported ${what}.`;
}

// ---- campaign clusters ------------------------------------------------------
export interface Cluster { id: string; incidentIds: string[]; categories: string[]; dateFrom: string; dateTo: string; identifiers: { type: EntityType; value: string; display: string; incidents: string[] }[]; bridges: boolean }
const STRONG: EntityType[] = ['phone', 'email', 'upi', 'bank_account', 'url', 'short_url', 'domain', 'ip'];
function identifierIndex(db: IncidentRecord[]) {
  const idx = new Map<string, { type: EntityType; value: string; incidents: string[] }>();
  for (const inc of db) for (const t of [...STRONG, 'ifsc' as EntityType, 'org' as EntityType]) for (const v of inc.entities[t] || []) {
    const k = `${t}:${v}`; const x = idx.get(k) || { type: t, value: v, incidents: [] }; if (!x.incidents.includes(inc.id)) x.incidents.push(inc.id); idx.set(k, x);
  }
  return idx;
}
export function computeClusters(db: IncidentRecord[]): Cluster[] {
  const parent = new Map(db.map(i => [i.id, i.id])); const find = (x: string): string => { while (parent.get(x) !== x) { parent.set(x, parent.get(parent.get(x)!)!); x = parent.get(x)!; } return x; };
  const idx = identifierIndex(db);
  for (const x of idx.values()) if (STRONG.includes(x.type)) for (let i = 1; i < x.incidents.length; i++) parent.set(find(x.incidents[i]), find(x.incidents[0]));
  const groups = new Map<string, string[]>(); for (const i of db) { const r = find(i.id); (groups.get(r) || groups.set(r, []).get(r)!).push(i.id); }
  const byId = new Map(db.map(i => [i.id, i]));
  const clusters: Cluster[] = [];
  for (const ids of groups.values()) {
    if (ids.length < 2) continue;
    const recs = ids.map(i => byId.get(i)!); const dates = recs.map(r => r.date).sort();
    const identifiers = [...idx.values()].filter(x => STRONG.includes(x.type) && x.incidents.length >= 2 && x.incidents.some(i => ids.includes(i))).map(x => ({ type: x.type, value: x.value, display: displayOf(x.type, x.value), incidents: x.incidents }));
    const categories = [...new Set(recs.map(r => r.category))];
    clusters.push({ id: '', incidentIds: ids.sort(), categories, dateFrom: dates[0], dateTo: dates[dates.length - 1], identifiers, bridges: categories.length > 1 });
  }
  clusters.sort((a, b) => b.incidentIds.length - a.incidentIds.length || a.incidentIds[0].localeCompare(b.incidentIds[0]));
  clusters.forEach((c, i) => (c.id = `CAMPAIGN-${String(i + 1).padStart(2, '0')}`));
  return clusters;
}

export interface Lead { type: EntityType; value: string; display: string; incidents: string[]; categories: string[]; crossCategory: boolean; priority: 'HIGH' | 'MEDIUM'; action: string }
const ACTION: Partial<Record<EntityType, string>> = {
  upi: 'Raise a VPA freeze/hold request with the PSP & bank nodal officer; pull the transaction trail.', bank_account: 'Request a lien/freeze and account-opening KYC via the bank.',
  phone: 'Request subscriber details and call-detail records via lawful process; consider SIM block.', email: 'Send preservation request to the mail provider; check header trail.',
  domain: 'File registrar abuse + hosting takedown; capture WHOIS/DNS history.', url: 'Capture in an isolated sandbox; submit to takedown feeds.', short_url: 'Resolve the redirect chain in a sandbox; report to the shortener.', ip: 'Request hosting-provider logs; look for co-hosted domains.',
};
export function investigatorLeads(db: IncidentRecord[]): Lead[] {
  const byId = new Map(db.map(i => [i.id, i])); const out: Lead[] = [];
  for (const x of identifierIndex(db).values()) {
    if (!STRONG.includes(x.type) || x.incidents.length < 2) continue;
    const cats = [...new Set(x.incidents.map(i => byId.get(i)!.category))];
    out.push({ type: x.type, value: x.value, display: displayOf(x.type, x.value), incidents: x.incidents, categories: cats, crossCategory: cats.length > 1, priority: x.incidents.length >= 3 || cats.length > 1 ? 'HIGH' : 'MEDIUM', action: ACTION[x.type] || 'Corroborate and watch-list.' });
  }
  const w = (l: Lead) => l.incidents.length * 10 + (l.crossCategory ? 25 : 0) + ((KB.match_weights as any)[l.type] ?? 0) * 5;
  return out.sort((a, b) => w(b) - w(a));
}

// ---- graph model ------------------------------------------------------------
export interface GNode { id: string; kind: 'incident' | 'entity' | 'evidence'; type: EntityType | 'incident' | 'evidence'; label: string; full: string; incidents: string[]; degree: number; category?: string; severity?: Severity; cluster?: string; synthetic: boolean; isNew?: boolean; matched?: boolean }
export interface GEdge { id: string; source: string; target: string; kind: 'contains' | 'observed' | 'pattern' }
export function buildGraph(db: IncidentRecord[], current?: { entities: Entity[]; matches: IncidentMatch[]; label?: string }): { nodes: GNode[]; edges: GEdge[]; clusters: Cluster[] } {
  const clusters = computeClusters(db); const clusterOf = new Map<string, string>(); for (const c of clusters) for (const i of c.incidentIds) clusterOf.set(i, c.id);
  const nodes = new Map<string, GNode>(); const edges: GEdge[] = [];
  for (const inc of db) nodes.set(`inc:${inc.id}`, { id: `inc:${inc.id}`, kind: 'incident', type: 'incident', label: inc.id.replace('SYN-', ''), full: inc.id, incidents: [inc.id], degree: 0, category: inc.category, severity: inc.severity, cluster: clusterOf.get(inc.id), synthetic: inc.origin === 'synthetic' });
  const ent = (type: EntityType, value: string): GNode => {
    const id = `ent:${type}:${value}`; let n = nodes.get(id);
    if (!n) { const d = displayOf(type, value); n = { id, kind: 'entity', type, label: d.length > 26 ? d.slice(0, 24) + '…' : d, full: d, incidents: [], degree: 0, synthetic: true }; nodes.set(id, n); }
    return n;
  };
  for (const inc of db) for (const [t, vals] of Object.entries(inc.entities) as [EntityType, string[]][]) for (const v of vals) {
    const n = ent(t, v); if (!n.incidents.includes(inc.id)) n.incidents.push(inc.id);
    edges.push({ id: `e:${inc.id}:${n.id}`, source: `inc:${inc.id}`, target: n.id, kind: 'contains' });
  }
  if (current) {
    const evi: GNode = { id: 'evi:current', kind: 'evidence', type: 'evidence', label: current.label ?? 'Submitted evidence', full: current.label ?? 'Submitted evidence', incidents: [], degree: 0, synthetic: false };
    nodes.set(evi.id, evi);
    for (const e of current.entities) { const existed = nodes.has(`ent:${e.type}:${e.value}`); const n = ent(e.type, e.value); if (!existed) n.isNew = true; n.matched = existed; edges.push({ id: `o:${n.id}`, source: evi.id, target: n.id, kind: 'observed' }); }
    for (const m of current.matches) if (m.kind === 'pattern') edges.push({ id: `p:${m.incident.id}`, source: evi.id, target: `inc:${m.incident.id}`, kind: 'pattern' });
  }
  for (const e of edges) { nodes.get(e.source)!.degree++; nodes.get(e.target)!.degree++; }
  return { nodes: [...nodes.values()], edges, clusters };
}
