import { test } from 'node:test';
import assert from 'node:assert/strict';
import C from '../shared/coverage_messages.json';
import { analyze } from '../src/engine';

// Broad regression corpus: many scam FAMILIES (jobs, loans, family-emergency, digital arrest, blackmail, QR/UPI-PIN, utility, courier, ...)
// and genuine look-alikes (bank alerts, OTPs, bills, orders, friends, awareness texts). Scams must reach at least MEDIUM; genuine messages must stay LOW.
const sev = (t: string) => analyze(t, []).score;

test('every scam family in the corpus is flagged (>= MEDIUM)', () => {
  const miss = (C.scam as { family: string; text: string }[]).filter(s => sev(s.text).total < 30).map(s => `${s.family}: ${s.text.slice(0, 70)}`);
  assert.deepEqual(miss, []);
});

test('genuine messages are not flagged (LOW)', () => {
  const bad = (C.legit as { kind: string; text: string }[]).filter(s => sev(s.text).total >= 30).map(s => `${s.kind}: ${s.text.slice(0, 70)} -> ${sev(s.text).total}`);
  assert.deepEqual(bad, []);
});
