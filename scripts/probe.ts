import msgs from '../shared/seed_messages.json';
import { analyze } from '../src/engine';
const extra = process.argv.slice(2);
const list = extra.length ? extra.map((m, i) => ({ id: 'ARG' + i, message: m })) : msgs;
for (const m of list as any[]) {
  const r = analyze(m.message, []);
  console.log('\n==', m.id, r.score.severity, r.score.total, '|', r.category.primary.label, '|', r.dna.code, r.dna.genes.map(g => g.value).join('/'));
  console.log('  ents:', r.entities.map(e => `${e.type}=${e.value}`).join('  '));
  if (r.ambiguous.length) console.log('  amb :', r.ambiguous.map(a => a.raw + ' (' + a.reason.slice(0, 30) + ')').join('; '));
  console.log('  ind :', r.indicators.map(h => `${h.id}+${h.points}`).join(' '), r.score.floorApplied ? ' FLOOR' : '');
  console.log('  fac :', r.score.factors.filter(f => f.kind !== 'indicator' && f.kind !== 'entity').map(f => f.label + ' ' + f.points).join(' | '));
}
