import db from '../shared/incidents.json';
import { analyze } from '../src/engine';
const r = analyze(process.argv[2], db as any);
console.log(r.score.severity, r.score.total, r.indicators.map(h => `${h.id}+${h.points} ${JSON.stringify(h.evidence)}`));
console.log(r.matches.map(m => `${m.incident.id} ${m.kind} ${m.confidence} ${JSON.stringify(m.breakdown)}`));
