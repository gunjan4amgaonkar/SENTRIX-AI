/**
 * Level-1 extraction service (runs fully in the browser, zero network).
 * Pipeline: normalize -> mask-and-scan (email, URL, UPI, bare domain, IFSC,
 * phone, bank account, IP, organisations) -> normalize values -> validate -> dedupe.
 * Each scanner masks the spans it consumed so later scanners cannot re-claim them
 * (e.g. the digits inside a UPI ID can never become a "phone number").
 */
import { KB, re, escapeRe, SHORTENER_SET, FREEMAIL_SET, registrable, isOfficialDomain, ORG_BY_ID } from './knowledge';
import type { Entity, EntityType, EntityClass, ExtractionResult, AmbiguousEntity, NormalizationReport } from './types';

export const MAX_INPUT = 10000;
const MASK = '\u0001';
const CLS: Record<EntityType, EntityClass> = {
  phone: 'contact', email: 'contact', upi: 'financial', bank_account: 'financial', ifsc: 'financial',
  domain: 'web', url: 'web', short_url: 'web', ip: 'web', org: 'impersonated',
};

/** Defang for safe display: hxxp, [.] — never produces something a browser would auto-link. */
export function defang(s: string): string {
  return s.replace(/https?:\/\//gi, m => m.replace(/t/gi, 'x')).replace(/\./g, '[.]').replace(/@/g, '[@]');
}

export function normalizeText(input: string): { text: string; report: NormalizationReport } {
  const originalLength = input.length;
  let s = input.length > MAX_INPUT ? input.slice(0, MAX_INPUT) : input;
  const truncated = input.length > MAX_INPUT;
  let zeroWidthRemoved = 0;
  const obfuscatedChars = (s.match(/[\uFF01-\uFF5E\u{1D400}-\u{1D7FF}\u2460-\u24FF]/gu) || []).length;
  s = s.replace(/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u00AD]/g, () => { zeroWidthRemoved++; return ''; });
  const nf = s.normalize('NFKC');
  const nfkcChanged = nf !== s;
  s = nf.replace(/\r\n?/g, '\n');
  let refanged = 0;
  s = s.replace(/\bhxxp(s?)(:\/\/|\[:\]\/\/)/gi, (_m, a) => { refanged++; return `http${a}://`; });
  s = s.replace(/\[\.\]|\(\.\)|\[dot\]|\(dot\)/gi, () => { refanged++; return '.'; });
  s = s.replace(/\[@\]|\[at\]|\(at\)/gi, () => { refanged++; return '@'; });
  return { text: s, report: { zeroWidthRemoved, obfuscatedChars, nfkcChanged, refanged, truncated, originalLength } };
}

function luhn(d: string): boolean {
  let sum = 0, alt = false;
  for (let i = d.length - 1; i >= 0; i--) { let n = +d[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } sum += n; alt = !alt; }
  return sum % 10 === 0;
}
function isPrivateIp(ip: string): boolean {
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || a === 0;
}
function fmtIndianMobile(d10: string) { return `+91 ${d10.slice(0, 5)} ${d10.slice(5)}`; }

// ---------------------------------------------------------------------------
const tldAlt = (l: string[]) => [...l].sort((a, b) => b.length - a.length).join('|');
const R = {
  email: () => re(String.raw`(?<![\w.%+-])[a-z0-9][a-z0-9._%+-]{0,63}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-])`),
  urlScheme: () => re(String.raw`(?:https?:\/\/|www\.)[^\s<>"'\x60\u0001]+`),
  upi: () => re(String.raw`(?<![\w.%+-])[a-z0-9][a-z0-9._-]{1,60}@[a-z][a-z0-9]{1,24}(?![\w@-])(?!\.[a-z])`),
  bare: () => re(String.raw`(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:${tldAlt(KB.bare_tlds)})(?![\w-])(?!\.[a-z0-9])(?:\/[^\s<>"'\x60\u0001]*)?`),
  ifsc: () => re(String.raw`(?<![A-Za-z0-9])[A-Za-z]{4}0[A-Za-z0-9]{6}(?![A-Za-z0-9])`),
  phoneIN: () => re(String.raw`(?<![\d.])(?:(?:\+|00)\s?91[\s.-]?|\(\+?91\)[\s.-]?|91[\s.-]?)0?[6-9]\d{4}[\s.-]?\d{5}(?!\d)`),
  phoneIN2: () => re(String.raw`(?<![\d.])0?[6-9]\d{4}[\s.-]?\d{5}(?!\d)`),
  phoneIN3: () => re(String.raw`(?<![\d.])[6-9]\d{2}[\s.-]\d{3}[\s.-]\d{4}(?!\d)`),
  tollfree: () => re(String.raw`(?<![\d.])1(?:800|860)[\s-]?\d{3,4}(?:[\s-]?\d{3,4})?(?!\d)`),
  phoneIntl: () => re(String.raw`(?<![\w])\+(?!91)\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){1,4}\d(?!\d)`),
  account: () => re(String.raw`(?<![\d.])\d{9,18}(?!\d)`),
  ip: () => re(String.raw`(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)(?!\.\d)(?:\/[^\s<>"'\x60\u0001]*)?`),
};
const ACCOUNT_CTX = /(?:a\/c|\bac\b|\bacc\b|acct|account|beneficiary|\bbank\b|ifsc|deposit|transfer to|payee|a\/c no)/i;
const REF_CTX = /(?:ref|reference|utr|txn|transaction|rrn|order|awb|tracking|consignment|cust|otp|invoice|bill no|id)\W{0,8}(?:no\.?|number|#|:)?\W{0,4}$/i;

type Acc = Map<string, Entity>;
function add(acc: Acc, type: EntityType, value: string, o: { display?: string; raw: string; span: [number, number]; confidence: number; notes?: string[]; meta?: Record<string, string> }) {
  const id = `${type}:${value}`;
  const ex = acc.get(id);
  if (ex) { ex.count++; ex.spans.push(o.span); ex.confidence = Math.max(ex.confidence, o.confidence); for (const n of o.notes ?? []) if (!ex.notes.includes(n)) ex.notes.push(n); return ex; }
  const e: Entity = { id, type, cls: CLS[type], value, display: o.display ?? value, raw: o.raw, spans: [o.span], count: 1, confidence: o.confidence, notes: [...(o.notes ?? [])], meta: o.meta ?? {} };
  acc.set(id, e);
  return e;
}

function trimUrl(u: string): string {
  let s = u;
  for (;;) {
    const n = s.replace(/[.,;:!?)\]}>'"।]+$/, '');
    if (n === s) break; s = n;
  }
  return s;
}

interface ParsedUrl { host: string; path: string; hasScheme: boolean; userinfo: boolean; port: string; scheme: string }
function parseUrl(raw: string): ParsedUrl | null {
  const m = /^(?:(https?):\/\/)?([^\/?#]*)([\/?#].*)?$/i.exec(raw);
  if (!m) return null;
  let auth = m[2]; const scheme = (m[1] || '').toLowerCase();
  const userinfo = auth.includes('@'); if (userinfo) auth = auth.slice(auth.lastIndexOf('@') + 1);
  let port = ''; const pm = /:(\d{1,5})$/.exec(auth); if (pm) { port = pm[1]; auth = auth.slice(0, -pm[0].length); }
  let host = auth.toLowerCase().replace(/\.+$/, '').replace(/^www\./, '');
  if (!host || !host.includes('.')) return null;
  let path = m[3] || '';
  path = path.replace(/#.*$/, '');
  if (path === '/') path = '';
  return { host, path, hasScheme: !!scheme, userinfo, port, scheme };
}

export function extract(input: string): ExtractionResult {
  const { text, report } = normalizeText(input);
  const acc: Acc = new Map();
  const ambiguous: AmbiguousEntity[] = [];
  let work = text;
  const mask = (s: number, e: number) => { work = work.slice(0, s) + MASK.repeat(e - s) + work.slice(e); };
  const scan = (rx: RegExp, cb: (m: RegExpExecArray, s: number, e: number) => boolean | void) => {
    const src = work; rx.lastIndex = 0; let m: RegExpExecArray | null;
    while ((m = rx.exec(src))) {
      if (m[0].length === 0) { rx.lastIndex++; continue; }
      const s = m.index, e = s + m[0].length;
      if (cb(m, s, e) !== false) mask(s, e);
    }
  };

  // 1. e-mail ---------------------------------------------------------------
  scan(R.email(), (m, s, e) => {
    const addr = m[0].toLowerCase(); const dom = addr.split('@')[1];
    const free = FREEMAIL_SET.has(dom);
    add(acc, 'email', addr, { display: defang(addr), raw: m[0], span: [s, e], confidence: 0.97, notes: free ? ['Free-mail provider'] : ['Custom / non-free-mail domain'] });
    if (!free) add(acc, 'domain', registrable(dom), { display: defang(registrable(dom)), raw: dom, span: [s, e], confidence: 0.8, notes: ['Seen as e-mail sender domain'], meta: { host: dom } });
  });

  // 2. URLs with scheme / www ------------------------------------------------
  const urlCands: { raw: string; s: number; e: number; scheme: boolean }[] = [];
  scan(R.urlScheme(), (m, s) => {
    const raw = trimUrl(m[0]); urlCands.push({ raw, s, e: s + raw.length, scheme: true });
    // mask only what we kept so trailing punctuation stays visible
    mask(s, s + raw.length); return false;
  });
  // 3. UPI IDs (after e-mail so name@bank.com is never a UPI) -----------------
  scan(R.upi(), (m, s, e) => {
    const full = m[0].toLowerCase(); const [local, handle] = full.split('@');
    const known = KB.upi_handles[handle];
    if (!known) {
      ambiguous.push({ raw: m[0], guess: 'upi', reason: `Looks like a UPI ID but "@${handle}" is not a recognised PSP handle`, span: [s, e], confidence: 0.55 });
      return true;
    }
    add(acc, 'upi', full, { raw: m[0], span: [s, e], confidence: 0.97, notes: [`PSP handle @${handle} → ${known}`] });
    if (/^[6-9]\d{9}$/.test(local)) add(acc, 'phone', '+91' + local, { display: fmtIndianMobile(local), raw: local, span: [s, e], confidence: 0.85, notes: ['Derived from UPI ID (phone-number VPA)'] });
  });
  // 4. bare domains (scheme-less) --------------------------------------------
  scan(R.bare(), (m, s) => {
    const raw = trimUrl(m[0]); urlCands.push({ raw, s, e: s + raw.length, scheme: false }); mask(s, s + raw.length); return false;
  });
  // process URL candidates in text order
  urlCands.sort((a, b) => a.s - b.s);
  for (const c of urlCands) {
    const p = parseUrl(c.raw); if (!p) continue;
    const span: [number, number] = [c.s, c.e];
    const isIp = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(p.host);
    const canon = p.host + (p.port && p.port !== '80' && p.port !== '443' ? ':' + p.port : '') + p.path;
    const notes: string[] = [];
    if (p.userinfo) notes.push('Contains user-info (@) before host — classic URL-obfuscation trick');
    if (p.scheme === 'http') notes.push('Unencrypted http://');
    if (p.host.includes('xn--')) notes.push('Punycode host (possible homoglyph look-alike)');
    if (isIp) {
      add(acc, 'ip', p.host, { display: defang(p.host), raw: p.host, span, confidence: 0.95, notes: isPrivateIp(p.host) ? ['Private / reserved range'] : ['Raw IP used as link host'] });
      add(acc, 'url', canon, { display: defang(canon), raw: c.raw, span, confidence: 0.97, notes });
      continue;
    }
    if (SHORTENER_SET.has(p.host)) {
      const msg = KB.messaging_hosts.includes(p.host);
      add(acc, 'short_url', canon, { display: defang(canon), raw: c.raw, span, confidence: 0.98, notes: [msg ? 'Messaging-app invite / contact link' : 'URL shortener — real destination hidden', ...notes], meta: { host: p.host } });
      if (p.host === 'wa.me') { const d = /^\/\+?(\d{10,13})/.exec(p.path); if (d) { const n = d[1].slice(-10); if (/^[6-9]/.test(n)) add(acc, 'phone', '+91' + n, { display: fmtIndianMobile(n), raw: n, span, confidence: 0.85, notes: ['Derived from wa.me link'] }); } }
      continue;
    }
    const reg = registrable(p.host);
    if (c.scheme || p.path) add(acc, 'url', canon, { display: defang(canon), raw: c.raw, span, confidence: c.scheme ? 0.97 : 0.88, notes, meta: { host: p.host } });
    add(acc, 'domain', reg, { display: defang(reg), raw: p.host, span, confidence: c.scheme ? 0.97 : 0.88, notes: p.host !== reg ? [`Host: ${defang(p.host)}`] : [], meta: { host: p.host } });
  }

  // 5. IFSC ----------------------------------------------------------------
  scan(R.ifsc(), (m, s, e) => {
    const code = m[0].toUpperCase(); const bank = KB.ifsc_banks[code.slice(0, 4)];
    if (!bank && m[0] !== code) return false;
    add(acc, 'ifsc', code, { raw: m[0], span: [s, e], confidence: bank ? 0.97 : 0.7, notes: [bank ? `Bank code ${code.slice(0, 4)} → ${bank}` : 'Unrecognised bank code'] });
  });

  // 6. phones (priority order, most specific first) --------------------------
  const phone = (rx: RegExp, kind: 'in' | 'toll' | 'intl') => scan(rx, (m, s, e) => {
    const d = m[0].replace(/\D/g, '');
    if (kind === 'toll') { if (d.length < 8 || d.length > 11) return false; add(acc, 'phone', d, { display: d, raw: m[0], span: [s, e], confidence: 0.85, notes: ['Toll-free number (1800/1860)'] }); return; }
    if (kind === 'intl') { if (d.length < 8 || d.length > 15) return false; add(acc, 'phone', '+' + d, { display: '+' + d, raw: m[0], span: [s, e], confidence: 0.8, notes: ['International number'] }); return; }
    let n = d; if (n.startsWith('00')) n = n.slice(2);
    if (n.length === 12 && n.startsWith('91')) n = n.slice(2);
    else if (n.length === 11 && n.startsWith('0')) n = n.slice(1);
    if (!/^[6-9]\d{9}$/.test(n)) return false;
    add(acc, 'phone', '+91' + n, { display: fmtIndianMobile(n), raw: m[0], span: [s, e], confidence: 0.95, notes: ['Indian mobile number (+91)'] });
  });
  phone(R.phoneIN(), 'in'); phone(R.tollfree(), 'toll'); phone(R.phoneIN2(), 'in'); phone(R.phoneIN3(), 'in'); phone(R.phoneIntl(), 'intl');

  // 7. bank accounts (context-gated) ------------------------------------------
  scan(R.account(), (m, s, e) => {
    const d = m[0]; const before = work.slice(Math.max(0, s - 18), s); const win = work.slice(Math.max(0, s - 45), e + 25);
    if (REF_CTX.test(before)) return false;
    if (d.length === 16 && luhn(d) && !ACCOUNT_CTX.test(win)) return true;           // payment-card number: never stored
    if (ACCOUNT_CTX.test(win)) { add(acc, 'bank_account', d, { display: d.replace(/(.{4})/g, '$1 ').trim(), raw: d, span: [s, e], confidence: 0.9, notes: ['Account-number keyword in context'] }); return; }
    if (d.length >= 11) ambiguous.push({ raw: d, guess: 'numeric_id', reason: 'Long number with no account/beneficiary context — could be an account, reference or ID', span: [s, e], confidence: 0.35 });
    return false;
  });

  // 8. IP addresses in plain text ---------------------------------------------
  scan(R.ip(), (m, s, e) => {
    const full = trimUrl(m[0]); const ip = full.split('/')[0]; const path = full.slice(ip.length).replace(/^\/$/, '');
    const span: [number, number] = [s, s + full.length];
    add(acc, 'ip', ip, { display: defang(ip), raw: ip, span, confidence: 0.9, notes: isPrivateIp(ip) ? ['Private / reserved range'] : ['Raw IP address'] });
    if (path) add(acc, 'url', ip + path, { display: defang(ip + path), raw: full, span, confidence: 0.9, notes: ['Link using a raw IP address'], meta: { host: ip } });
    void e;
  });

  // 9. impersonated organisations (longest alias first, masking consumed text) --
  const aliases: { alias: string; orgId: string }[] = [];
  for (const o of KB.orgs) for (const a of o.aliases) aliases.push({ alias: a, orgId: o.id });
  aliases.sort((a, b) => b.alias.length - a.alias.length);
  let owork = work;
  for (const { alias, orgId } of aliases) {
    const rx = re(String.raw`(?<![\w-])${escapeRe(alias).replace(/\s+/g, '\\s+')}(?![\w-])`);
    let m: RegExpExecArray | null;
    while ((m = rx.exec(owork))) {
      const s = m.index, e = s + m[0].length; const o = ORG_BY_ID.get(orgId)!;
      add(acc, 'org', o.name, { raw: m[0], span: [s, e], confidence: 0.9, notes: [`Category: ${o.cat}`], meta: { orgId: o.id, cat: o.cat } });
      owork = owork.slice(0, s) + MASK.repeat(e - s) + owork.slice(e);
    }
  }
  // brand tokens inside non-official domains also surface the impersonated org
  for (const e of [...acc.values()].filter(x => x.type === 'domain')) {
    const host = e.meta.host || e.value;
    const tokens = host.split(/[^a-z]+/).filter(Boolean);
    const label = registrable(host).split('.')[0];
    for (const o of KB.orgs) {
      if (isOfficialDomain(host, o)) continue;
      const hit = o.tokens.find(t => tokens.includes(t) || (t.length >= 5 && label.includes(t)));
      if (hit) {
        const ex = acc.get(`org:${o.name}`);
        if (ex) { if (!ex.notes.some(n => n.startsWith('Brand token'))) ex.notes.push(`Brand token "${hit}" appears in unofficial domain ${defang(registrable(host))}`); }
        else add(acc, 'org', o.name, { raw: hit, span: e.spans[0], confidence: 0.8, notes: [`Category: ${o.cat}`, `Brand token "${hit}" appears in unofficial domain ${defang(registrable(host))}`], meta: { orgId: o.id, cat: o.cat, via: 'domain' } });
      }
    }
  }

  const all = [...acc.values()];
  const entities = all.filter(e => e.confidence >= 0.6);
  for (const e of all) if (e.confidence < 0.6) ambiguous.push({ raw: e.raw, guess: e.type, reason: 'Low extractor confidence', span: e.spans[0], confidence: e.confidence });
  const order: EntityType[] = ['phone', 'email', 'upi', 'bank_account', 'ifsc', 'url', 'short_url', 'domain', 'ip', 'org'];
  entities.sort((a, b) => order.indexOf(a.type) - order.indexOf(b.type) || a.spans[0][0] - b.spans[0][0]);
  return { text, entities, ambiguous, normalization: report };
}
