import K from '../../shared/knowledge.json';

export interface Rule { id: string; label: string; group: string; cat: string | null; weight: number; why: string; neutralize?: boolean; patterns: string[] }
export interface Org { id: string; name: string; cat: string; aliases: string[]; domains: string[]; tokens: string[]; gov: boolean }
export const KB = K as unknown as {
  version: string;
  thresholds: { medium: number; high: number; compress_above: number; compress_scale: number };
  rules: Rule[]; neutralizers: string[];
  legit: { otp_warning: { label: string; points: number }; passive_txn: { label: string; points: number; pattern: string }; official_domain: { label: string; points: number } };
  categories: Record<string, { label: string; short: string }>;
  advice: Record<string, any>; orgs: Org[];
  shorteners: string[]; messaging_hosts: string[]; free_mail: string[]; suspicious_tlds: string[];
  bare_tlds: string[]; url_tlds_extra: string[]; second_level: string[]; lure_domain_tokens: string[];
  upi_handles: Record<string, string>; ifsc_banks: Record<string, string>; match_weights: Record<string, number>;
};
export const ENGINE_VERSION = KB.version;
export const re = (src: string, flags = 'gi') => new RegExp(src, flags);
export const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
export const SHORTENER_SET = new Set(KB.shorteners);
export const FREEMAIL_SET = new Set(KB.free_mail);
export const SUSP_TLD_SET = new Set(KB.suspicious_tlds);
export const SECOND_LEVEL_SET = new Set(KB.second_level);
export const ORG_BY_ID = new Map(KB.orgs.map(o => [o.id, o]));
export function registrable(host: string): string {
  const labels = host.split('.');
  if (labels.length <= 2) return host;
  const last2 = labels.slice(-2).join('.');
  return SECOND_LEVEL_SET.has(last2) ? labels.slice(-3).join('.') : last2;
}
export function tldOf(host: string): string { const l = host.split('.'); return l[l.length - 1]; }
export function isOfficialDomain(host: string, org: Org): boolean {
  const reg = registrable(host);
  if (org.domains.some(d => host === d || host.endsWith('.' + d) || reg === d)) return true;
  if (org.gov && org.domains.length === 0) return /\.(gov|nic)\.in$/.test(host);
  return false;
}
