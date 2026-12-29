/**
 * Threat Indicator Assessment + transparent risk scoring.
 * Every point in the final 0-100 score is traceable to a named factor (see ScoreResult.factors).
 * Nothing here is produced by an LLM.
 */
import { KB, re, registrable, tldOf, isOfficialDomain, SUSP_TLD_SET, ORG_BY_ID } from './knowledge';
import { defang } from './extract';
import type { Entity, ExtractionResult, IndicatorHit, ScoreFactor, ScoreResult, Severity, CategoryResult, IncidentMatch, Recommendations } from './types';

export const GROUPS = ['Urgency', 'Pressure & Threat', 'Payment Demand', 'Credential Theft', 'Malicious Delivery', 'Lure & Reward', 'Social Engineering', 'Impersonation'] as const;
const snip = (s: string) => { const t = s.replace(/\s+/g, ' ').trim(); return t.length > 90 ? t.slice(0, 87) + '…' : t; };

function blank(text: string, patterns: string[]): { text: string; hit: boolean } {
  let out = text, hit = false;
  for (const p of patterns) out = out.replace(re(p), m => { hit = true; return ' '.repeat(m.length); });
  return { text: out, hit };
}

export function detectIndicators(ex: ExtractionResult): { hits: IndicatorHit[]; otpWarning: boolean } {
  const { text, entities } = ex;
  const hits: IndicatorHit[] = [];
  const { text: neutral, hit: otpWarning } = blank(text, KB.neutralizers);

  // ---- 1. regex / heuristic rules ----------------------------------------
  for (const r of KB.rules) {
    const hay = r.neutralize ? neutral : text;
    const ev: string[] = []; const spans: [number, number][] = [];
    for (const p of r.patterns) {
      const rx = re(p); let m: RegExpExecArray | null;
      while ((m = rx.exec(hay))) {
        if (!m[0].length) { rx.lastIndex++; continue; }
        const s = snip(text.slice(m.index, m.index + m[0].length));
        if (!ev.includes(s) && ev.length < 3) ev.push(s);
        if (spans.length < 4) spans.push([m.index, m.index + m[0].length]);
      }
    }
    if (ev.length) hits.push({ id: r.id, label: r.label, group: r.group, cat: r.cat, points: r.weight, evidence: ev, why: r.why, spans, source: 'rule' });
  }
  const has = (id: string) => hits.some(h => h.id === id);
  const ents = (t: string) => entities.filter(e => e.type === t);

  // ---- 2. entity-derived indicators ---------------------------------------
  const shorts = ents('short_url');
  if (shorts.length) {
    const real = shorts.some(e => !KB.messaging_hosts.includes(e.meta.host));
    hits.push({ id: 'SHORT_LINK', label: real ? 'Shortened URL hides destination' : 'Messaging-app contact link', group: 'Malicious Delivery', cat: null,
      points: real ? 12 : 6, evidence: shorts.map(e => e.display).slice(0, 3), spans: shorts.flatMap(e => e.spans).slice(0, 4), source: 'entity',
      why: real ? 'URL shorteners conceal the real destination, so the link cannot be vetted before it is opened.' : 'Moves the victim onto an unmonitored chat channel controlled by the sender.' });
  }
  const orgs = ents('org');
  const orgObjs = orgs.map(o => ORG_BY_ID.get(o.meta.orgId)!).filter(Boolean);
  let domCap = 22; let anyOfficial = false;
  for (const d of ents('domain')) {
    const host = d.meta.host || d.value; const reg = d.value; const reasons: string[] = []; let pts = 0;
    if (orgObjs.some(o => isOfficialDomain(host, o))) { anyOfficial = true; continue; }
    const tokens = host.split(/[^a-z]+/).filter(Boolean); const label = reg.split('.')[0];
    const brand = KB.orgs.find(o => !isOfficialDomain(host, o) && o.tokens.some(t => tokens.includes(t) || (t.length >= 5 && label.includes(t))));
    if (brand) { pts += 14; reasons.push(`Look-alike: contains the brand "${brand.name.split(' (')[0]}" but is not one of its official domains`); }
    const tld = tldOf(host); if (SUSP_TLD_SET.has(tld)) { pts += 6; reasons.push(`Low-reputation TLD ".${tld}" frequently abused in scam campaigns`); }
    if (host.includes('xn--')) { pts += 8; reasons.push('Punycode (xn--) host — possible homoglyph look-alike'); }
    const hy = (label.match(/-/g) || []).length; if (hy >= 2) { pts += 4; reasons.push(`${hy} hyphens in the name — keyword-stuffed domain pattern`); }
    if (host.split('.').length >= 5) { pts += 4; reasons.push('Unusually deep sub-domain chain'); }
    const lure = tokens.filter(t => KB.lure_domain_tokens.includes(t)); if (new Set(lure).size >= 2 && !brand) { pts += 4; reasons.push(`Scam-vocabulary words in the name (${[...new Set(lure)].join(', ')})`); }
    if (pts > 0) {
      const take = Math.min(pts, domCap); domCap -= take;
      hits.push({ id: 'DOMAIN_RISK', label: 'Suspicious link target', group: 'Malicious Delivery', cat: null, points: take, evidence: [defang(reg), ...reasons].slice(0, 4), spans: d.spans.slice(0, 2), source: 'entity',
        why: 'Domain characteristics commonly seen in phishing infrastructure (these are heuristics about the domain name, not a verdict on who owns it).' });
    }
  }
  for (const u of ents('url')) {
    if (u.meta.host && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(u.value.split(/[\/:]/)[0])) hits.push({ id: 'IP_LINK', label: 'Link points to a raw IP address', group: 'Malicious Delivery', cat: null, points: 14, evidence: [u.display], spans: u.spans, source: 'entity', why: 'Legitimate services almost never ask users to open links using bare IP addresses.' });
  }
  for (const u of [...ents('url'), ...ents('ip')]) if (u.notes.some(n => n.startsWith('Contains user-info'))) { hits.push({ id: 'URL_USERINFO', label: 'URL obfuscation with "@"', group: 'Malicious Delivery', cat: null, points: 10, evidence: [u.display], spans: u.spans, source: 'entity', why: 'Text before "@" in a URL is ignored by browsers and is used to disguise the real host.' }); break; }

  // impersonation (only scored when the message also shows threat behaviour)
  const rulePts = hits.filter(h => h.source === 'rule' && !['CLICK_LINK', 'UPI_PAYMENT_REQUEST', 'CHAT_REDIRECT'].includes(h.id)).reduce((a, h) => a + h.points, 0);
  const threatOrgs = orgs.filter(o => ['bank', 'government', 'courier', 'utility', 'financial', 'telecom', 'ecommerce'].includes(o.meta.cat));
  if (threatOrgs.length && rulePts >= 14) {
    hits.push({ id: 'IMPERSONATION', label: 'Impersonates a trusted organisation', group: 'Impersonation', cat: null, points: 8, evidence: threatOrgs.map(o => o.value).slice(0, 4), spans: threatOrgs.flatMap(o => o.spans).slice(0, 4), source: 'entity',
      why: 'A trusted brand/authority is invoked alongside pressure or payment demands. Naming an organisation is not itself proof of impersonation — the combination is.' });
    const dom = ents('domain').filter(d => !orgObjs.some(o => isOfficialDomain(d.meta.host || d.value, o)));
    const checkable = orgObjs.some(o => o.domains.length > 0 || o.gov);
    if (dom.length && checkable) hits.push({ id: 'ORG_DOMAIN_MISMATCH', label: 'Link domain ≠ organisation\'s official domain', group: 'Impersonation', cat: null, points: 12, evidence: [`Named: ${threatOrgs.map(o => o.value).join(', ')}`, `Link: ${dom.map(d => d.display).join(', ')}`].slice(0, 3), spans: dom.flatMap(d => d.spans).slice(0, 3), source: 'entity',
      why: 'The message names an organisation but links to a domain outside that organisation\'s known official domains.' });
  }
  // payment to a handle quoted in the message
  if ((ents('upi').length || ents('bank_account').length) && (has('UPI_PAYMENT_REQUEST') || has('ADVANCE_FEE'))) {
    const t = [...ents('upi'), ...ents('bank_account')];
    hits.push({ id: 'PAYMENT_TO_HANDLE', label: 'Payment routed to an ID quoted in the message', group: 'Payment Demand', cat: null, points: 10, evidence: t.map(e => e.display).slice(0, 3), spans: t.flatMap(e => e.spans).slice(0, 3), source: 'entity',
      why: 'Official billers/agencies collect through their own verified portals, not by asking you to pay an individual-style UPI ID or account number.' });
  }
  // obfuscation / shouting
  const n = ex.normalization;
  if (n.zeroWidthRemoved > 0 || n.obfuscatedChars > 0) hits.push({ id: 'OBFUSCATION', label: 'Text obfuscation (hidden / look-alike characters)', group: 'Social Engineering', cat: null, points: 6, evidence: [`${n.zeroWidthRemoved} zero-width, ${n.obfuscatedChars} look-alike characters removed/normalized`], spans: [], source: 'entity', why: 'Invisible or styled Unicode is used to dodge spam filters and keyword detection.' });
  const letters = text.replace(/[^A-Za-z]/g, '');
  if ((letters.length >= 30 && letters.replace(/[^A-Z]/g, '').length / letters.length >= 0.6) || /!{3,}/.test(text)) hits.push({ id: 'SHOUTING', label: 'Shouting / alarmist formatting', group: 'Social Engineering', cat: null, points: 4, evidence: ['Excessive capitals or exclamation marks'], spans: [], source: 'entity', why: 'Alarmist formatting is used to provoke panic.' });
  const dateless = hits; // keep reference clarity
  return { hits: dateless, otpWarning };
}

// -------------------------------------------------------------------------
const compress = (x: number) => {
  const T = KB.thresholds; if (x <= T.compress_above) return x;
  return T.compress_above + (100 - T.compress_above) * (1 - Math.exp(-(x - T.compress_above) / T.compress_scale));
};
export const severityOf = (t: number): Severity => (t >= KB.thresholds.high ? 'HIGH' : t >= KB.thresholds.medium ? 'MEDIUM' : 'LOW');

export function computeScore(ex: ExtractionResult, hits: IndicatorHit[], otpWarning: boolean, matches: IncidentMatch[] = []): ScoreResult {
  const has = (id: string) => hits.some(h => h.id === id);
  const factors: ScoreFactor[] = hits.map(h => ({ label: h.label, points: h.points, kind: h.source === 'rule' ? 'indicator' : 'entity', ref: h.id }));

  // synergies — independent signals reinforcing each other
  const pay = has('UPI_PAYMENT_REQUEST') || has('ADVANCE_FEE');
  const cred = has('OTP_REQUEST') || has('CREDENTIAL_PROMPT') || has('REMOTE_ACCESS');
  const lure = ['LOTTERY_PRIZE', 'INVESTMENT_RETURNS', 'JOB_TASK', 'REFUND_CASHBACK', 'COURIER_CUSTOMS'].some(has);
  const link = ex.entities.some(e => e.type === 'url' || e.type === 'short_url' || e.type === 'domain');
  const syn = (c: boolean, label: string, pts: number) => { if (c) factors.push({ label, points: pts, kind: 'synergy' }); };
  syn(has('URGENCY') && pay, 'Synergy: urgency + payment demand', 8);
  syn(has('IMPERSONATION') && link, 'Synergy: impersonation + link', 6);
  syn(cred && has('URGENCY'), 'Synergy: credential request + urgency', 6);
  syn(lure && pay, 'Synergy: lure + payment/fee demand', 8);

  // legitimacy signals (bounded — a scammer can copy these too)
  if (otpWarning) factors.push({ label: KB.legit.otp_warning.label, points: KB.legit.otp_warning.points, kind: 'legit' });
  const threatSignals = hits.some(h => ['UPI_PAYMENT_REQUEST', 'OTP_REQUEST', 'CLICK_LINK', 'CREDENTIAL_PROMPT', 'KYC_UPDATE', 'ACCOUNT_SUSPENSION'].includes(h.id)) || link;
  if (!threatSignals && re(KB.legit.passive_txn.pattern).test(ex.text)) factors.push({ label: KB.legit.passive_txn.label, points: KB.legit.passive_txn.points, kind: 'legit' });
  const orgObjs = ex.entities.filter(e => e.type === 'org').map(o => ORG_BY_ID.get(o.meta.orgId)!).filter(Boolean);
  if (ex.entities.some(e => e.type === 'domain' && orgObjs.some(o => isOfficialDomain(e.meta.host || e.value, o)))) factors.push({ label: KB.legit.official_domain.label, points: KB.legit.official_domain.points, kind: 'legit' });

  // case-database corroboration (labelled — it is demo/synthetic data)
  const idMatches = matches.filter(m => m.kind === 'identifier' && m.shared.some(s => !s.generic));
  const contentRaw = factors.reduce((a, f) => a + f.points, 0);
  if (idMatches.length && contentRaw >= 15) factors.push({ label: `Case-DB corroboration: ${idMatches.length} related incident(s) share identifiers (demo data)`, points: Math.min(15, idMatches.length * 5), kind: 'intel' });

  const raw = Math.max(0, factors.reduce((a, f) => a + f.points, 0));
  const contentOnly = Math.max(0, factors.filter(f => f.kind !== 'intel').reduce((a, f) => a + f.points, 0));
  let total = Math.round(Math.min(100, compress(raw)));

  // severity floors: single decisive behaviours that justify HIGH on their own
  let floor: string | null = null;
  const floors: [boolean, string][] = [
    [has('OTP_REQUEST') && (has('IMPERSONATION') || link || has('URGENCY')), 'Floor: OTP/PIN request combined with impersonation, link or urgency'],
    [has('REMOTE_ACCESS'), 'Floor: remote-access tool request'],
    [has('APK_FILE') && (has('IMPERSONATION') || link || has('URGENCY')), 'Floor: APK install instruction with impersonation, link or urgency'],
    [has('GOVT_LEGAL_THREAT') && pay, 'Floor: legal/arrest threat combined with payment demand'],
  ];
  for (const [c, l] of floors) if (c && total < KB.thresholds.high) { total = KB.thresholds.high; floor = l; factors.push({ label: l, points: 0, kind: 'floor' }); break; }

  const bd = new Map<string, number>(GROUPS.map(g => [g, 0]));
  for (const h of hits) bd.set(h.group, (bd.get(h.group) || 0) + h.points);
  const g = [...bd.values()].filter(v => v > 0).length;
  const confidence = g === 0 ? 0.85 : Math.min(0.97, 0.2 + 0.14 * g);
  const confidenceReason = g === 0 ? 'No threat signals found — absence of signals is not proof of safety.' : `${g} of ${GROUPS.length} independent signal groups corroborate this assessment.`;
  return { raw: Math.round(raw), total, severity: severityOf(total), contentTotal: Math.round(Math.min(100, compress(contentOnly))), factors, breakdown: GROUPS.map(gr => ({ group: gr, points: bd.get(gr) || 0 })), floorApplied: floor, confidence: +confidence.toFixed(2), confidenceReason };
}

export function classify(ex: ExtractionResult, hits: IndicatorHit[], total: number): { primary: CategoryResult; others: CategoryResult[] } {
  const votes: Record<string, number> = {};
  for (const h of hits) if (h.cat) votes[h.cat] = (votes[h.cat] || 0) + h.points;
  for (const o of ex.entities.filter(e => e.type === 'org')) {
    const c = o.meta.cat;
    if (c === 'utility') votes.electricity = (votes.electricity || 0) + 10;
    else if (c === 'courier') votes.courier = (votes.courier || 0) + 10;
    else if (c === 'government') votes.govt_impersonation = (votes.govt_impersonation || 0) + 6;
    else if (c === 'bank' || c === 'financial') votes.banking_kyc = (votes.banking_kyc || 0) + 6;
  }
  if (votes.apk_malware) votes.apk_malware *= 1.5;
  if (votes.remote_access) votes.remote_access *= 1.5;
  if (votes.upi_payment && Object.keys(votes).length > 1) votes.upi_payment *= 0.6;
  let entries = Object.entries(votes).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]);
  if (!entries.length) entries = total >= KB.thresholds.medium ? [['phishing', 1]] : [['none', 1]];
  else if (entries[0][1] < 24 && total < KB.thresholds.medium) entries = [['none', 1]];
  const sum = entries.reduce((a, [, v]) => a + v, 0);
  const mk = ([id, v]: [string, number]): CategoryResult => ({ id, label: KB.categories[id].label, votes: +v.toFixed(1), share: +(v / sum).toFixed(2) });
  return { primary: mk(entries[0]), others: entries.slice(1, 3).map(mk).filter(c => c.share >= 0.12) };
}

export function buildExplanation(hits: IndicatorHit[], score: ScoreResult, categoryLabel: string): string[] {
  const out: string[] = [];
  const ranked = [...hits].sort((a, b) => b.points - a.points).slice(0, 7);
  for (const h of ranked) out.push(`${h.label} (+${h.points}): ${h.why}${h.evidence.length ? ` Evidence: “${h.evidence.slice(0, 2).join('” · “')}”.` : ''}`);
  if (score.floorApplied) out.push(`${score.floorApplied.replace('Floor: ', 'Severity floor applied — ')}.`);
  if (!hits.length) out.push('No recognised scam patterns, risky link characteristics or credential requests were found.');
  else out.unshift(`Classified as “${categoryLabel}” with ${score.severity} severity (${score.total}/100). ${score.confidenceReason}`);
  return out;
}

export function recommend(ex: ExtractionResult, categoryId: string): Recommendations {
  const A = KB.advice; const cat = A[categoryId] || A.none;
  const user = [...(categoryId === 'none' ? [] : A._common_user), ...cat.user];
  const investigator = [...cat.inv];
  const doms = ex.entities.filter(e => e.type === 'domain' || e.type === 'short_url');
  if (doms.length) investigator.push(`Do not browse to ${doms.slice(0, 3).map(d => d.display).join(', ')} from a production machine — analyse in an isolated sandbox only.`);
  if (ex.entities.some(e => e.type === 'upi' || e.type === 'bank_account')) investigator.push('Prepare a freeze/lien request for the payment identifiers via the bank or PSP nodal officer.');
  if (ex.entities.some(e => e.type === 'phone')) investigator.push('Request subscriber details / call-detail records for the phone number(s) via lawful process.');
  if (categoryId !== 'none') investigator.push(...A._common_inv);
  return { user, investigator };
}
