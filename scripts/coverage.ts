import C from '../shared/coverage_messages.json';
import { analyze } from '../src/engine';
const show = process.argv.includes('-v');
let missed = 0, weak = 0, fa = 0;
for (const s of C.scam as any[]) { const r: any = analyze(s.text, []); const ok = r.score.total >= 30; if (!ok) missed++; if (r.score.total < 60) weak++; if (!ok || show) console.log(ok ? ' ok ' : 'MISS', String(r.score.total).padStart(3), r.category.primary.id.padEnd(12), s.family.padEnd(18), s.text.slice(0, 70)); }
for (const l of C.legit as any[]) { const r: any = analyze(l.text, []); const bad = r.score.total >= 30; if (bad) fa++; if (bad || show) console.log(bad ? 'FALS' : ' ok ', String(r.score.total).padStart(3), l.kind.padEnd(18), l.text.slice(0, 70)); }
console.log(`\nscams: ${C.scam.length}  missed(<30): ${missed}  below HIGH: ${weak}   |   legit: ${C.legit.length}  false alarms(>=30): ${fa}`);
