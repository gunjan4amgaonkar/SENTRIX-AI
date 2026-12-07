import { useMemo, useState } from 'react';
import { LuSearch, LuX, LuFilter, LuCrosshair } from 'react-icons/lu';
import { extract, computeClusters, TYPE_LABEL, displayOf, KB } from '../engine';
import type { IncidentRecord, EntityType } from '../engine';
import { Card, Sev, Synthetic, DnaStrand, TypeIcon, TYPE_COLOR, TYPE_NAME, catLabel } from './kit';
import { actions, getDb, useStore } from './store';

type SortKey = 'date' | 'score' | 'id';
export function Incidents() {
  useStore(); const db = getDb(); const [q, setQ] = useState(''); const [cat, setCat] = useState(''); const [sev, setSev] = useState(''); const [org, setOrg] = useState('');
  const [sort, setSort] = useState<{ k: SortKey; d: 1 | -1 }>({ k: 'date', d: -1 }); const [open, setOpen] = useState<string | null>(null); const [idq, setIdq] = useState('');
  const clusters = useMemo(() => computeClusters(db), [db.length]); const clusterOf = (id: string) => clusters.find(c => c.incidentIds.includes(id))?.id ?? '—';
  const ids = (i: IncidentRecord) => Object.entries(i.entities).filter(([t]) => t !== 'org').reduce((a, [, v]) => a + v!.length, 0);

  const rows = useMemo(() => {
    const t = q.trim().toLowerCase().replace(/[\[\]]/g, '');
    return db.filter(i => (!cat || i.category === cat) && (!sev || i.severity === sev) && (!org || i.origin === org)
      && (!t || i.id.toLowerCase().includes(t) || i.message.toLowerCase().includes(t) || Object.values(i.entities).flat().some(v => v!.toLowerCase().includes(t))))
      .sort((a, b) => sort.d * ((sort.k === 'score' ? (a.score ?? 0) - (b.score ?? 0) : String(a[sort.k]).localeCompare(String(b[sort.k])))));
  }, [db.length, q, cat, sev, org, sort]);

  // identifier lookup: normalise the query exactly like evidence is normalised (so "98765 43210" == "+919876543210")
  const lookup = useMemo(() => {
    const t = idq.trim(); if (t.length < 3) return null;
    const ex = extract(t).entities.filter(e => e.type !== 'org');
    const probes = ex.length ? ex.map(e => ({ type: e.type as EntityType, value: e.value, display: e.display })) : [];
    const hits = probes.map(p => ({ ...p, incidents: db.filter(i => (i.entities[p.type] || []).includes(p.value)) }));
    const fuzzy = !probes.length ? db.filter(i => Object.values(i.entities).flat().some(v => v!.toLowerCase().includes(t.toLowerCase()))) : [];
    return { hits, fuzzy, t };
  }, [idq, db.length]);

  const sel = db.find(i => i.id === open) ?? null;
  const th = (k: SortKey, label: string) => <th className="sortable" onClick={() => setSort(s => ({ k, d: s.k === k ? (-s.d as 1 | -1) : -1 }))} aria-sort={sort.k === k ? (sort.d === 1 ? 'ascending' : 'descending') : 'none'}>{label}{sort.k === k ? (sort.d === 1 ? ' ▲' : ' ▼') : ''}</th>;

  return (
    <div className="wrap">
      <div className="page-head"><h2>Incident Intelligence</h2><p>Searchable case database of historical fraud reports. The 12 seeded records are <b>synthetic demo data</b>; records you add from the analyzer are labelled as analyst-added.</p></div>
      <Card title="Suspicious-identifier lookup" icon={<LuCrosshair size={16} />} right={<Synthetic />}>
        <div className="row"><div className="sp" style={{ position: 'relative' }}><LuSearch size={15} style={{ position: 'absolute', left: 11, top: 11, color: '#5d6b8f' }} /><input className="input" style={{ paddingLeft: 34 }} placeholder="Phone, UPI ID, e-mail, domain, account no. … any format (e.g. 90000 11001)" value={idq} onChange={e => setIdq(e.target.value)} data-testid="id-lookup" aria-label="Identifier lookup" /></div></div>
        {lookup && (
          <div style={{ marginTop: 12 }} data-testid="lookup-result">
            {lookup.hits.map(h => (
              <div key={h.type + h.value} style={{ marginBottom: 10 }}>
                <div className="row wrap-r"><TypeIcon type={h.type} /><span className="mono">{h.display}</span><span className="pill neutral">{TYPE_LABEL[h.type]}</span><span className={`pill ${h.incidents.length ? 'HIGH' : 'LOW'}`}>{h.incidents.length ? `in ${h.incidents.length} record${h.incidents.length > 1 ? 's' : ''}` : 'no record'}</span></div>
                <div className="row wrap-r" style={{ marginTop: 6 }}>{h.incidents.map(i => <button key={i.id} className="chip-btn mono" onClick={() => setOpen(i.id)}>{i.id}</button>)}</div>
                {!h.incidents.length && <div className="dim" style={{ fontSize: 12.5, marginTop: 4 }}>Not present in this demo database. Absence of a record is not evidence that the identifier is legitimate.</div>}
              </div>
            ))}
            {!lookup.hits.length && (lookup.fuzzy.length ? <div className="row wrap-r">{lookup.fuzzy.map(i => <button key={i.id} className="chip-btn mono" onClick={() => setOpen(i.id)}>{i.id}</button>)}</div> : <div className="dim">No recognisable identifier in that text and no partial match.</div>)}
          </div>
        )}
      </Card>
      <div className="row wrap-r filter-bar" style={{ margin: '16px 0 10px' }}>
        <div className="filter-search" style={{ position: 'relative', width: 'min(300px, 100%)' }}><LuFilter size={14} style={{ position: 'absolute', left: 11, top: 12, color: '#5d6b8f' }} /><input className="input" style={{ paddingLeft: 32 }} placeholder="Filter by ID, text or identifier" value={q} onChange={e => setQ(e.target.value)} data-testid="inc-search" aria-label="Filter incidents" /></div>
        <select className="filter-select" value={cat} onChange={e => setCat(e.target.value)} style={{ width: 230 }} aria-label="Category"><option value="">All categories</option>{Object.entries(KB.categories).filter(([k]) => k !== 'none').map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select>
        <select className="filter-select" value={sev} onChange={e => setSev(e.target.value)} style={{ width: 150 }} aria-label="Severity"><option value="">All severities</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select>
        <select className="filter-select" value={org} onChange={e => setOrg(e.target.value)} style={{ width: 170 }} aria-label="Origin"><option value="">All origins</option><option value="synthetic">Synthetic demo</option><option value="analyst">Analyst-added</option></select>
        <span className="sp" /><span className="muted" data-testid="inc-count">{rows.length} of {db.length} incidents</span>
      </div>
      <div className="card flat" style={{ overflow: 'auto' }}>
        <table className="tbl" data-testid="inc-table">
          <thead><tr>{th('id', 'Incident')}{th('date', 'Date')}<th>Category</th><th>Severity</th>{th('score', 'Score')}<th>Identifiers</th><th>Campaign</th><th>Scam DNA</th><th>Origin</th></tr></thead>
          <tbody>{rows.map(i => <tr key={i.id} className={open === i.id ? 'sel' : ''} onClick={() => setOpen(i.id)} tabIndex={0} onKeyDown={e => e.key === 'Enter' && setOpen(i.id)}>
            <td className="mono">{i.id}</td><td>{i.date}</td><td>{catLabel(i.category)}</td><td><Sev s={i.severity} /></td><td className="mono">{i.score}</td><td className="mono">{ids(i)}</td><td className="mono">{clusterOf(i.id)}</td><td className="mono dim">{i.dna.code}</td>
            <td>{i.origin === 'synthetic' ? <span className="pill demo">SYNTHETIC</span> : <span className="pill info">ANALYST</span>}</td></tr>)}
            {!rows.length && <tr><td colSpan={9}><div className="empty">No incidents match the filters.</div></td></tr>}</tbody>
        </table>
      </div>
      {sel && (
        <>
          <div className="scrim" onClick={() => setOpen(null)} />
          <aside className="drawer" role="dialog" aria-label={`Incident ${sel.id}`}>
            <div className="dh"><b className="mono" style={{ fontSize: 15 }}>{sel.id}</b>{sel.origin === 'synthetic' ? <Synthetic /> : <span className="pill info">ANALYST-ADDED</span>}<span className="sp" /><button className="btn sm ghost" onClick={() => setOpen(null)} aria-label="Close"><LuX size={16} /></button></div>
            <div className="db">
              <div className="row wrap-r"><Sev s={sel.severity} /><span className="pill info">{catLabel(sel.category)}</span><span className="pill neutral">{sel.date}</span><span className="pill neutral">{clusterOf(sel.id)}</span></div>
              <div><div className="tag" style={{ marginBottom: 6 }}>Message (plain text — never rendered as a link)</div><div className="msgbox" style={{ marginTop: 0 }}>{sel.message}</div></div>
              <div><div className="tag" style={{ marginBottom: 4 }}>Extracted entities</div>
                {Object.entries(sel.entities).flatMap(([t, vs]) => vs!.map(v => <div className="ent" key={t + v}><span className="t" style={{ color: TYPE_COLOR[t as EntityType] }}>{TYPE_NAME[t as EntityType]}</span><span className="v">{displayOf(t as EntityType, v)}<span className="seen" style={{ display: db.filter(i => (i.entities[t as EntityType] || []).includes(v)).length > 1 ? undefined : 'none' }}>seen in {db.filter(i => (i.entities[t as EntityType] || []).includes(v)).length}</span></span></div>))}</div>
              <div><div className="tag">Matching indicators</div><div className="row wrap-r" style={{ marginTop: 6 }}>{sel.indicators.map(x => <span key={x} className="pill neutral mono">{x}</span>)}</div></div>
              <div><div className="tag">Scam DNA · {sel.dna.code}</div><DnaStrand dna={sel.dna} compact /></div>
              <div><div className="tag" style={{ marginBottom: 6 }}>Related incidents (shared identifiers)</div>
                {db.filter(o => o.id !== sel.id).map(o => { const sh = (Object.keys(sel.entities) as EntityType[]).filter(t => t !== 'org' && t !== 'ifsc').flatMap(t => (sel.entities[t] || []).filter(v => (o.entities[t] || []).includes(v)).map(v => displayOf(t, v))); return sh.length ? <div className="lead" key={o.id} style={{ marginBottom: 8 }} onClick={() => setOpen(o.id)} role="button" tabIndex={0}><div className="row"><b className="mono">{o.id}</b><Sev s={o.severity} /><span className="sp" /><span className="dim" style={{ fontSize: 12 }}>{catLabel(o.category)}</span></div><div className="mono dim" style={{ fontSize: 12, marginTop: 3 }}>shares: {sh.join(', ')}</div></div> : null; })}
              </div>
              <button className="btn" onClick={() => { actions.selectIncident(`inc:${sel.id}`); actions.go('network'); }}>Show in Scam DNA Network</button>
            </div>
          </aside>
        </>
      )}
    </div>
  );
}
