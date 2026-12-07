import { useMemo } from 'react';
import { LuActivity, LuShieldAlert, LuFingerprint, LuNetwork, LuPlay, LuDatabase, LuTarget, LuCalendar } from 'react-icons/lu';
import samples from '../../shared/samples.json';
import { computeClusters, investigatorLeads } from '../engine';
import { Card, Sev, Synthetic, SEV_COLOR, catLabel, TypeIcon, fmtDate, TYPE_NAME } from './kit';
import { actions, getDb, useStore } from './store';

function Kpi({ label, value, foot, icon }: { label: string; value: number | string; foot: string; icon: React.ReactNode }) {
  return <div className="card kpi"><div className="lab">{label}<span className="ic">{icon}</span></div><div className="val" data-testid={`kpi-${label.replace(/\W+/g, '-').toLowerCase()}`}>{value}</div><div className="foot">{foot}</div></div>;
}

export function Dashboard() {
  const s = useStore(); const db = getDb(); const H = s.history;
  const clusters = useMemo(() => computeClusters(db), [db.length]);
  const leads = useMemo(() => investigatorLeads(db), [db.length]);
  const linked = new Set(H.flatMap(h => h.matches.filter(m => m.kind === 'identifier').map(m => m.incident.id))).size;
  const high = H.filter(h => h.score.severity === 'HIGH').length; const ents = H.reduce((a, h) => a + h.entities.length, 0);
  const cats = useMemo(() => { const m = new Map<string, number>(); for (const i of db) m.set(i.category, (m.get(i.category) || 0) + 1); return [...m].sort((a, b) => b[1] - a[1]); }, [db.length]);
  const sevCount = { HIGH: db.filter(i => i.severity === 'HIGH').length, MEDIUM: db.filter(i => i.severity === 'MEDIUM').length, LOW: db.filter(i => i.severity === 'LOW').length };
  const months = useMemo(() => {
    const m = new Map<string, { HIGH: number; MEDIUM: number; LOW: number }>(); const dates = db.map(i => i.date.slice(0, 7)).sort(); if (!dates.length) return [];
    let [y, mo] = dates[0].split('-').map(Number); const [ey, em] = dates[dates.length - 1].split('-').map(Number);
    while (y < ey || (y === ey && mo <= em)) { m.set(`${y}-${String(mo).padStart(2, '0')}`, { HIGH: 0, MEDIUM: 0, LOW: 0 }); mo++; if (mo > 12) { mo = 1; y++; } }
    for (const i of db) m.get(i.date.slice(0, 7))![i.severity]++;
    return [...m];
  }, [db.length]);
  const maxM = Math.max(1, ...months.map(([, v]) => v.HIGH + v.MEDIUM + v.LOW));
  const maxC = Math.max(1, ...cats.map(c => c[1]));
  const demo = (samples as any[]).find(x => x.id === 'electricity').text as string;
  const sharedIds = leads.length;

  return (
    <div className="wrap">
      <div className="page-head row" style={{ alignItems: 'flex-end' }}>
        <div><h2>Threat Intelligence Dashboard</h2><p>Live picture of the evidence you have analyzed, plus the seeded case database used for cross-incident matching.</p></div>
        <span className="sp" /><button className="btn primary" onClick={() => actions.demo(demo)} data-testid="run-demo"><LuPlay size={15} /> Run live demo</button>
      </div>
      <div className="grid g4">
        <Kpi label="Evidence analyzed" value={H.length} foot="this browser · your analyses" icon={<LuActivity size={18} />} />
        <Kpi label="High-risk detections" value={high} foot={H.length ? `${Math.round((high / H.length) * 100)}% of analyzed evidence` : 'none yet'} icon={<LuShieldAlert size={18} />} />
        <Kpi label="Identified entities" value={ents} foot="phones, UPI, domains, accounts, orgs…" icon={<LuFingerprint size={18} />} />
        <Kpi label="Linked incidents" value={linked} foot="distinct case records matched by identifier" icon={<LuNetwork size={18} />} />
      </div>
      {!H.length && <div className="notice" style={{ marginTop: 16 }}><LuPlay size={16} /><div><b>No evidence analyzed yet.</b> The four metrics above are computed from your own analyses and start at zero. Press <b>Run live demo</b> to analyze a sample electricity-disconnection scam end-to-end.</div></div>}

      <div className="grid g-main" style={{ marginTop: 16 }}>
        <Card title="Case database overview" icon={<LuDatabase size={16} />} right={<Synthetic />}>
          <div className="row wrap-r" style={{ gap: 26, marginBottom: 14 }}>
            <div><div className="tag">Reports</div><b style={{ fontSize: 22 }}>{db.length}</b></div>
            <div><div className="tag">Campaign clusters</div><b style={{ fontSize: 22 }}>{clusters.length}</b></div>
            <div><div className="tag">Shared identifiers</div><b style={{ fontSize: 22 }}>{sharedIds}</b></div>
            <div><div className="tag">Severity</div><div className="row" style={{ marginTop: 4 }}>{(['HIGH', 'MEDIUM', 'LOW'] as const).map(k => <span key={k} className={`pill ${k}`}>{sevCount[k]} {k}</span>)}</div></div>
          </div>
          <div className="tag" style={{ marginBottom: 6 }}>Incidents by scam category</div>
          <svg viewBox={`0 0 560 ${cats.length * 26 + 4}`} width="100%" role="img" aria-label="Incidents by category">
            {cats.map(([c, n], i) => <g key={c} transform={`translate(0,${i * 26})`}><text x="0" y="16" fill="#aebbe0" fontSize="12">{catLabel(c).replace(' / Digital Arrest', '')}</text><rect x="230" y="5" width={Math.max(6, (n / maxC) * 290)} height="14" rx="3" fill="url(#bg1)" /><text x={238 + (n / maxC) * 290} y="17" fill="#e7edff" fontSize="12" fontFamily="var(--mono)">{n}</text></g>)}
            <defs><linearGradient id="bg1"><stop offset="0" stopColor="#4c8dff" /><stop offset="1" stopColor="#22d3ee" /></linearGradient></defs>
          </svg>
        </Card>
        <Card title="Top investigator leads" icon={<LuTarget size={16} />} right={<Synthetic />}>
          {!leads.length && <div className="dim">No identifier is shared by more than one incident yet.</div>}
          <div className="grid" style={{ gap: 9 }}>
            {leads.slice(0, 5).map(l => (
              <div className="lead" key={l.type + l.value} onClick={() => { actions.selectIncident(`ent:${l.type}:${l.value}`); actions.go('network'); }} tabIndex={0} role="button">
                <div className="row"><TypeIcon type={l.type} /><span className="tag">{TYPE_NAME[l.type]}</span><span className="sp" /><span className={`pill ${l.priority === 'HIGH' ? 'HIGH' : 'MEDIUM'}`}>{l.priority}</span></div>
                <div style={{ margin: '4px 0' }}><b>{l.display}</b></div>
                <div className="dim" style={{ fontSize: 12 }}>{l.incidents.length} incidents{l.crossCategory ? ' · crosses categories' : ''} — {l.action}</div>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <div className="grid g-main" style={{ marginTop: 16 }}>
        <Card title="Evidence timeline" icon={<LuCalendar size={16} />} right={<Synthetic />}>
          <svg viewBox={`0 0 ${Math.max(520, months.length * 56)} 170`} width="100%" role="img" aria-label="Incidents per month">
            {months.map(([k, v], i) => { let y = 130; const x = 16 + i * 56; return <g key={k}>{(['HIGH', 'MEDIUM', 'LOW'] as const).map(sv => { const h = (v[sv] / maxM) * 100; y -= h; return h ? <rect key={sv} x={x} y={y} width="34" height={h} rx="2" fill={SEV_COLOR[sv]} opacity=".85" /> : null; })}<text x={x + 17} y="148" fill="#8e9cc0" fontSize="10.5" textAnchor="middle">{k.slice(2)}</text><text x={x + 17} y={128 - ((v.HIGH + v.MEDIUM + v.LOW) / maxM) * 100 - 6} fill="#e7edff" fontSize="11" textAnchor="middle" fontFamily="var(--mono)">{v.HIGH + v.MEDIUM + v.LOW}</text></g>; })}
          </svg>
        </Card>
        <Card title="Recent analyses" icon={<LuActivity size={16} />}>
          {!H.length && <div className="dim">Your analyses will appear here.</div>}
          <div className="grid" style={{ gap: 8 }}>
            {H.slice(0, 5).map(h => <div key={h.id} className="lead" onClick={() => actions.open(h.id)} role="button" tabIndex={0}><div className="row"><Sev s={h.score.severity} /><b>{h.score.total}</b><span className="sp" /><span className="dim" style={{ fontSize: 12 }}>{fmtDate(h.createdAt)}</span></div><div className="trunc" style={{ maxWidth: '100%', marginTop: 4 }}>{h.original.replace(/\s+/g, ' ')}</div></div>)}
          </div>
        </Card>
      </div>
    </div>
  );
}
