// Builds shared/incidents.json from the authored synthetic messages by running the real extraction/scoring engine.
import fs from 'node:fs';
import msgs from '../shared/seed_messages.json';
import { makeRecord } from '../src/engine';
const out = (msgs as any[]).map(m => makeRecord(m.id, m.message, m.date, 'synthetic'));
fs.writeFileSync(new URL('../shared/incidents.json', import.meta.url), JSON.stringify(out, null, 1));
console.log('wrote', out.length, 'synthetic incidents');
for (const r of out) console.log(r.id, r.category.padEnd(18), r.severity.padEnd(6), r.score, r.dna.code, Object.entries(r.entities).filter(([k]) => k !== 'org').map(([k, v]) => `${k}:${v!.length}`).join(' '));
