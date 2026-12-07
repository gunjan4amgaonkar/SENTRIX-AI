// Snapshot of engine behaviour on samples + adversarial edge cases. Consumed by BOTH the TS and Python test suites (parity).
import fs from 'node:fs';
import samples from '../shared/samples.json';
import db from '../shared/incidents.json';
import { analyze } from '../src/engine';
import type { IncidentRecord } from '../src/engine';

export const EDGE: { name: string; text: string }[] = [
  { name: 'otp_hdfc_benign', text: '123456 is your OTP for HDFC Bank NetBanking login. Do not share it with anyone. If not you call 1800 258 6161.' },
  { name: 'kyc_defanged', text: 'Your KYC is pending. Update now: hxxps://sbi-kyc-update[.]xyz/login?id=7 or visit 192.168.4.5/verify. Contact support@sbi-kyc-update[.]xyz' },
  { name: 'anydesk_phones', text: 'Install AnyDesk and share the 9 digit code, your account has been frozen. Call 098765-43210 / 9876 543 210 / +44 7911 123456' },
  { name: 'fullwidth_upi_phone', text: 'Win ₹10 lakh!!! ＣＬＩＣＫ http://bit.ly/3xYzAb now. Pay ₹499 fee to 9876543210@ybl. Account no 123456789012 SBIN0001234 Beneficiary Rohan' },
  { name: 'ip_urls', text: 'Visit 192.168.4.5/verify now or http://45.33.12.9:8080/login. Win Rs.5,000 today' },
  { name: 'defanged_mail', text: 'Check hxxps://login-secure[.]top/a?b=1 and mail help[at]fraud-desk[.]top about your refund claim' },
  { name: 'zero_width', text: 'Pay now to my​ upi id test.user@oksbi urgent, account blocked' },
  { name: 'unknown_handle', text: 'please send to call@home or meet@5pm tomorrow, thanks a lot' },
  { name: 'long_numeric', text: 'Your tracking code is 98765432109876 please wait for the update' },
  { name: 'card_number', text: 'Card 4111111111111111 was used at store on 05-12-2026 for Rs 540' },
  { name: 'false_domain_traps', text: 'Visit now.Click here. Mr.Sharma said no.1 e.g. U.S. Rs.2,860. Version 2.0.1 released' },
  { name: 'hindi_mixed', text: 'आपका बिजली कनेक्शन आज रात कट जाएगा। 9000011001 पर कॉल करें' },
  { name: 'benign_chat', text: 'Hi, are we meeting at 5pm tomorrow? Bring the report. Thanks, Ravi' },
  { name: 'official_domain_link', text: 'HDFC Bank: view your statement at https://www.hdfcbank.com/statements anytime. Thank you for banking with us.' },
  { name: 'wa_link', text: 'Send Rs 500 to enroll, chat now wa.me/919000099009 and join t.me/quickprofit_vip for guaranteed returns' },
  { name: 'email_only', text: 'Congratulations winner! Your lottery prize is waiting, mail claims.desk@kbc-luckydraw-india.top now' },
];

export function snapshot(text: string, database: IncidentRecord[]) {
  const r = analyze(text, database, { id: 'T', now: new Date('2026-01-01T00:00:00Z') });
  return {
    entities: r.entities.map(e => `${e.type}:${e.value}`).sort(),
    ambiguous: r.ambiguous.map(a => a.raw).sort(),
    indicators: r.indicators.map(h => `${h.id}:${h.points}`).sort(),
    raw: r.score.raw, total: r.score.total, severity: r.score.severity, floor: r.score.floorApplied,
    category: r.category.primary.id, dna: r.dna.code,
    matches: r.matches.map(m => `${m.incident.id}:${m.kind}:${m.confidence}`),
    warnings: r.matchWarnings,
  };
}
if (process.argv[1]?.endsWith('build-golden.ts')) {
  const cases = [...(samples as any[]).map(s => ({ name: 'sample_' + s.id, text: s.text })), ...EDGE]
    .map(c => ({ ...c, expect: snapshot(c.text, db as unknown as IncidentRecord[]) }));
  fs.writeFileSync(new URL('../shared/golden.json', import.meta.url), JSON.stringify(cases, null, 1));
  for (const c of cases) console.log(c.name.padEnd(24), c.expect.severity.padEnd(6), String(c.expect.total).padStart(3), c.expect.category.padEnd(18), c.expect.entities.join(' ').slice(0, 110), '|M:', c.expect.matches.length);
}
