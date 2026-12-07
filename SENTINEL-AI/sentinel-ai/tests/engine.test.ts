import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import db from '../shared/incidents.json';
import samples from '../shared/samples.json';
import golden from '../shared/golden.json';
import { analyze, extract, makeRecord, defang, validateInput, buildGraph, computeClusters, investigatorLeads } from '../src/engine';
import { snapshot } from '../scripts/build-golden';
import type { IncidentRecord } from '../src/engine';
const DB = db as unknown as IncidentRecord[];
const S = Object.fromEntries((samples as any[]).map(s => [s.id, s.text as string]));
const run = (t: string) => analyze(t, DB, { id: 'T', now: new Date('2026-01-01') });

test('golden snapshot parity (regression + cross-language contract)', () => {
  for (const c of golden as any[]) assert.deepEqual(snapshot(c.text, DB), c.expect, c.name);
});

test('seed DB: 8-12 synthetic reports, fully populated, consistent with the extractor', () => {
  assert.ok(DB.length >= 8 && DB.length <= 12);
  for (const r of DB) {
    assert.equal(r.origin, 'synthetic');
    for (const k of ['id', 'category', 'date', 'severity', 'message', 'entities', 'indicators', 'dna']) assert.ok((r as any)[k], `${r.id}.${k}`);
    const again = makeRecord(r.id, r.message, r.date);
    assert.deepEqual(again.entities, r.entities, r.id + ' entities drift');
    assert.deepEqual(again.indicators, r.indicators, r.id + ' indicators drift');
  }
});

test('PS example: UPI handle seen in 3 previous electricity reports', () => {
  const r = run(S.electricity);
  assert.equal(r.score.severity, 'HIGH');
  assert.equal(r.category.primary.id, 'electricity');
  assert.ok(r.matchWarnings.includes('Warning: This UPI handle appeared in 3 previous electricity scam reports.'), r.matchWarnings.join('|'));
  assert.ok(r.matchWarnings.some(w => w.startsWith('Warning: This phone number appeared in 2 previous electricity scam reports')));
  assert.deepEqual(r.matches.filter(m => m.kind === 'identifier').map(m => m.incident.id).sort(), ['SYN-2025-0101', 'SYN-2025-0102', 'SYN-2025-0103']);
});

test('required entity classes extracted + normalized', () => {
  const r = run(S.electricity); const t = (x: string) => r.entities.filter(e => e.type === x).map(e => e.value);
  assert.deepEqual(t('phone'), ['+919000011001']); assert.deepEqual(t('upi'), ['billdesk.mseb01@okaxis']);
  assert.deepEqual(t('domain'), ['msedcl-bill-update.xyz']); assert.deepEqual(t('org'), ['MSEDCL (Mahavitaran)']);
  const inv = run(S.investment); assert.deepEqual(inv.entities.filter(e => e.type === 'bank_account').map(e => e.value), ['50100234567890']);
  assert.deepEqual(inv.entities.filter(e => e.type === 'ifsc').map(e => e.value), ['HDFC0001234']);
  const ip = extract('open http://45.33.12.9:8080/login or 10.0.0.1'); assert.deepEqual(ip.entities.filter(e => e.type === 'ip').map(e => e.value).sort(), ['10.0.0.1', '45.33.12.9']);
  const sh = extract('go bit.ly/3xYzAb now'); assert.equal(sh.entities.find(e => e.type === 'short_url')?.value, 'bit.ly/3xYzAb');
  const courier = run(S.courier); assert.ok(courier.entities.some(e => e.type === 'org' && e.meta.cat === 'courier'));
  const gov = run(S.arrest); assert.ok(gov.entities.some(e => e.type === 'org' && e.meta.cat === 'government'));
});

test('phone normalization variants collapse to one canonical entity', () => {
  const e = extract('call 098765-43210, 9876543210, +91 98765 43210 or 91-9876543210').entities.filter(x => x.type === 'phone');
  assert.equal(e.length, 1); assert.equal(e[0].value, '+919876543210'); assert.equal(e[0].count, 4);
});

test('UPI vs e-mail vs phone-digit isolation', () => {
  const r = extract('mail a.b@gmail.com pay 9876543210@ybl or xy@okaxis');
  assert.deepEqual(r.entities.filter(e => e.type === 'email').map(e => e.value), ['a.b@gmail.com']);
  assert.deepEqual(r.entities.filter(e => e.type === 'upi').map(e => e.value).sort(), ['9876543210@ybl', 'xy@okaxis']);
  assert.equal(r.entities.filter(e => e.type === 'phone').length, 1); // derived from the VPA, not double-counted
});

test('defanged input is re-fanged for analysis but always displayed defanged', () => {
  const r = extract('see hxxps://evil-login[.]top/x and mail a[at]evil-login[.]top');
  assert.ok(r.entities.some(e => e.type === 'domain' && e.value === 'evil-login.top'));
  assert.ok(r.entities.some(e => e.type === 'email' && e.value === 'a@evil-login.top'));
});

test('no false positives on benign / trap text', () => {
  for (const id of ['legit_otp', 'legit_txn']) { const r = run(S[id]); assert.equal(r.score.severity, 'LOW', id); assert.equal(r.matches.length, 0); }
  const traps = extract('Visit now.Click here. Mr.Sharma said no.1 e.g. U.S. Rs.2,860. Version 2.0.1 released');
  assert.equal(traps.entities.length, 0);
  assert.equal(extract('Card 4111111111111111 was used on 05-12-2026').entities.length, 0, 'card numbers are never extracted');
  assert.equal(run('Hi, are we meeting at 5pm tomorrow? Bring the report.').score.total, 0);
});

test('official-domain links are not penalised', () => {
  const r = run('HDFC Bank: view your statement at https://www.hdfcbank.com/statements anytime.');
  assert.equal(r.score.severity, 'LOW'); assert.ok(!r.indicators.some(i => i.id === 'DOMAIN_RISK'));
});

test('scoring is explainable: factors sum to raw; severity bands; floors', () => {
  for (const c of golden as any[]) {
    const r = run(c.text); const sum = r.score.factors.reduce((a, f) => a + f.points, 0);
    assert.equal(Math.max(0, Math.round(sum)), r.score.raw, c.name);
    assert.equal(r.score.severity, r.score.total >= 60 ? 'HIGH' : r.score.total >= 30 ? 'MEDIUM' : 'LOW', c.name);
    assert.ok(r.score.total >= 0 && r.score.total <= 100);
  }
  assert.equal(run('Install AnyDesk now and share the code').score.severity, 'HIGH');
});

test('matches are real set intersections (nothing invented) and confidence is bounded', () => {
  for (const s of samples as any[]) {
    const r = run(s.text);
    for (const m of r.matches) {
      assert.ok(m.confidence >= 0.3 && m.confidence <= 0.99);
      for (const sh of m.shared) { assert.ok(r.entities.some(e => e.type === sh.type && e.value === sh.value)); assert.ok((m.incident.entities[sh.type] || []).includes(sh.value)); }
      if (m.kind === 'identifier') assert.ok(m.shared.length > 0);
    }
  }
  assert.equal(run(S.kyc).matches.length, 0); assert.equal(run(S.task).matches.length, 0);
});

test('SECURITY: engine output never contains a live URL; defang is idempotent-safe', () => {
  const evil = `<script>alert(1)</script> <img src=x onerror=alert(2)> javascript:alert(3) http://evil.xyz/a?b=<svg onload=alert(4)> '; DROP TABLE users;-- ${S.electricity}`;
  const r = run(evil);
  for (const e of r.entities) if (['url', 'domain', 'short_url', 'ip', 'email'].includes(e.type)) assert.ok(!/https?:\/\//i.test(e.display) && !e.display.includes('.') || e.display.includes('[.]') || e.display.includes('[@]'), e.display);
  assert.equal(defang('http://a.b/c'), 'hxxp://a[.]b/c');
  assert.ok(!defang('https://x.y').toLowerCase().startsWith('http'));
  assert.ok(r.original.includes('<script>'), 'raw text is preserved verbatim as data (it is only ever rendered as a text node)');
});

test('input validation', () => {
  assert.equal(validateInput('   ').ok, false); assert.equal(validateInput('hey').ok, false); assert.equal(validateInput('Pay now to x@okaxis').ok, true);
  assert.ok(validateInput('a'.repeat(10001)).warning);
  const big = analyze('pay now x@okaxis '.repeat(2000), DB); assert.ok(big.extraction.normalization.truncated);
});

test('determinism', () => { assert.deepEqual(snapshot(S.electricity, DB), snapshot(S.electricity, DB)); });

test('Scam DNA: identical genome => identical code; clusters & leads from the DB', () => {
  const a = run(S.electricity); const b = DB.find(x => x.id === 'SYN-2025-0101')!;
  assert.equal(a.dna.code, b.dna.code);
  const clusters = computeClusters(DB); assert.ok(clusters.length >= 3);
  const big = clusters[0]; assert.ok(big.incidentIds.length >= 5 && big.bridges, 'electricity + lottery bridged via shared phone');
  const leads = investigatorLeads(DB); assert.equal(leads[0].priority, 'HIGH'); assert.ok(leads.every(l => l.incidents.length >= 2));
  const g = buildGraph(DB, { entities: a.entities, matches: a.matches });
  assert.ok(g.nodes.some(n => n.kind === 'evidence') && g.edges.some(e => e.kind === 'observed'));
  assert.ok(g.nodes.filter(n => n.kind === 'incident').length === DB.length);
});

test('analyst-added records join the DB and are matched next time (duplicate detection too)', () => {
  const first = run(S.kyc); assert.equal(first.matches.length, 0);
  const rec = makeRecord('ANL-1', S.kyc, '2026-01-01', 'analyst');
  const second = analyze(S.kyc.replace('icici-secure-kyc.top/login', 'icici-secure-kyc.top/other'), [...DB, rec]);
  assert.ok(second.matches.some(m => m.incident.id === 'ANL-1'));
  assert.equal(analyze(S.kyc, [...DB, rec]).duplicateOf, 'ANL-1');
});

test('knowledge file is the single source for both engines', () => assert.ok(fs.existsSync(new URL('../shared/knowledge.json', import.meta.url))));
