import { useEffect, useMemo, useState } from 'react';
import { LuSearch, LuTarget, LuFingerprint, LuNetwork, LuInfo } from 'react-icons/lu';
import { buildGraph, investigatorLeads, KB } from '../engine';
import type { EntityType, GNode } from '../engine';
import { Card, Sev, Synthetic, DnaStrand, TypeIcon, TYPE_COLOR, TYPE_NAME, catLabel } from './kit';
import { NetworkGraph } from './NetworkGraph';
import { actions, getDb, useStore } from './store';

const TOGGLES: EntityType[] = ['phone', 'upi', 'email', 'domain', 'url', 'short_url', 'bank_account', 'ifsc', 'ip', 'org'];
export function Network() {
  const s = useStore(); const db = getDb();
  const [overlayId, setOverlayId] = useState<string>(s.currentId ?? ''); const [hidden, setHidden] = useState<Set<string>>(new Set(['org', 'ifsc']));
  const [leaves, setLeaves] = useState(true); const [q, setQ] = useState(''); const [focus, setFocus] = useState(0);
  const overlay = s.history.find(h => h.id === overlayId) ?? null;
  const g = useMemo(() => buildGraph(db, overlay ? { entities: overlay.entities, matches: overlay.matches, label: 'Submitted evidence' } : undefined), [db.length, overlay?.id]);
  const leads = useMemo(() => investigatorLeads(db), [db.length]);
  const sel = s.selectedIncident; const node = g.nodes.find(n => n.id === sel) ?? null;
  useEffect(() => { if (sel && !g.nodes.some(n => n.id === sel)) actions.selectIncident(null); }, [g]);
  const sharedCount = g.nodes.filter(n => n.kind === 'entity' && n.incidents.length >= 2).length;
  const toggle = (t: string) => setHidden(h => { const n = new Set(h); n.has(t) ? n.delete(t) : n.add(t); return n; });
  const incOf = (id: string) => db.find(i => i.id === id)!;
  const onSearch = (e: React.KeyboardEvent) => { if (e.key !== 'Enter' || !q.trim()) return; const k = q.trim().toLowerCase().replace(/[\[\]\s]/g, ''); const m = g.nodes.find(n => n.full.toLowerCase().replace(/[\[\]\s]/g, '').includes(k)); if (m) { actions.selectIncident(m.id); if (m.kind === 'entity' && hidden.has(m.type)) toggle(m.type); } else actions.toast('No node matches that identifier.'); };

  return (
    <div className="wrap">
      <div className="page-head"><h2>Scam DNA Network</h2><p>Every incident and identifier in the case database as one interactive graph. Shared phone numbers, UPI handles, domains and accounts pull separate reports into <b>campaign clusters</b>; identical scam genomes are tracked even when identifiers change.</p></div>
      <div className="row wrap-r" style={{ marginBottom: 12 }}>
        <span className="pill neutral">{g.nodes.length} nodes</span><span className="pill neutral">{g.edges.length} links</span><span className="pill info">{g.clusters.length} campaign clusters</span><span className="pill HIGH">{sharedCount} shared identifiers</span><Synthetic />
        <span className="sp" />
        <label className="muted" style={{ fontSize: 12.5 }}>Overlay evidence:</label>
        <select value={overlayId} onChange={e => setOverlayId(e.target.value)} style={{ width: 'min(280px, 100%)' }} data-testid="overlay-select">
          <option value="">— none —</option>{s.history.map(h => <option key={h.id} value={h.id}>{h.id} · {h.score.severity} {h.score.total} · {h.original.slice(0, 28).replace(/\s+/g, ' ')}…</option>)}
        </select>
      </div>
      <div className="net">
        <div className="stage-box" data-testid="graph-stage">
          <div className="gtools">
            <div style={{ position: 'relative' }}><LuSearch size={14} style={{ position: 'absolute', left: 9, top: 9, color: '#5d6b8f' }} /><input className="input" style={{ paddingLeft: 28 }} placeholder="Find identifier / incident ↵" value={q} onChange={e => setQ(e.target.value)} onKeyDown={onSearch} aria-label="Search graph" data-testid="graph-search" /></div>
            <span className={`tog${leaves ? '' : ' off'}`} onClick={() => setLeaves(!leaves)} role="switch" aria-checked={leaves} tabIndex={0} onKeyDown={e => e.key === 'Enter' && setLeaves(!leaves)}>Only shared identifiers</span>
            <button className="btn sm" onClick={() => setFocus(f => f + 1)}>Re-center</button>
          </div>
          <NetworkGraph nodes={g.nodes} edges={g.edges} clusters={g.clusters} selectedId={sel} onSelect={actions.selectIncident} hiddenTypes={hidden} hideLeaves={leaves} query={q} focusSignal={focus} />
          <div className="gleg">
            <span className="tog" style={{ cursor: 'default' }}><i style={{ background: '#22d3ee', borderRadius: 3 }} />Incident (⬡)</span>
            {TOGGLES.map(t => <span key={t} className={`tog${hidden.has(t) ? ' off' : ''}`} onClick={() => toggle(t)} role="switch" aria-checked={!hidden.has(t)} tabIndex={0} onKeyDown={e => e.key === 'Enter' && toggle(t)}><i style={{ background: TYPE_COLOR[t] }} />{TYPE_NAME[t]}</span>)}
          </div>
        </div>
        <div className="side-col">
          {node ? <NodePanel node={node} /> : (
            <>
              <Card title="Campaign clusters" icon={<LuNetwork size={16} />} right={<Synthetic />}>
                <div className="grid" style={{ gap: 9 }}>
                  {g.clusters.map(c => (
                    <div className="lead" key={c.id} onClick={() => actions.selectIncident(`inc:${c.incidentIds[0]}`)} role="button" tabIndex={0}>
                      <div className="row"><b>{c.id}</b><span className="pill info">{c.incidentIds.length} incidents</span>{c.bridges && <span className="pill MEDIUM">cross-category</span>}</div>
                      <div className="dim" style={{ fontSize: 12, marginTop: 4 }}>{c.categories.map(catLabel).join(' + ')} · {c.dateFrom} → {c.dateTo}</div>
                      <div className="dim" style={{ fontSize: 12 }}>{c.identifiers.length} shared identifier(s)</div>
                    </div>
                  ))}
                </div>
              </Card>
              <Card title="Investigator leads (pivot identifiers)" icon={<LuTarget size={16} />} right={<Synthetic />}>
                <div className="grid" style={{ gap: 9 }}>
                  {leads.slice(0, 6).map(l => (
                    <div className="lead" key={l.type + l.value} onClick={() => actions.selectIncident(`ent:${l.type}:${l.value}`)} role="button" tabIndex={0}>
                      <div className="row"><TypeIcon type={l.type} /><span className="tag">{TYPE_NAME[l.type]}</span><span className="sp" /><span className={`pill ${l.priority === 'HIGH' ? 'HIGH' : 'MEDIUM'}`}>{l.priority}</span></div>
                      <div><b>{l.display}</b></div><div className="dim" style={{ fontSize: 12 }}>{l.incidents.length} incidents{l.crossCategory ? ' · bridges categories' : ''}</div>
                    </div>
                  ))}
                </div>
              </Card>
              <div className="notice demo"><LuInfo size={16} /><div>All nodes come from <b>synthetic demo data</b> (plus any records you added). Connections show where identifiers repeat — they are leads, not proof of who is behind a scam.</div></div>
            </>
          )}
        </div>
      </div>
    </div>
  );

  function NodePanel({ node }: { node: GNode }) {
    const close = <button className="btn sm ghost" onClick={() => actions.selectIncident(null)}>Close ✕</button>;
    if (node.kind === 'evidence') return <Card title="Submitted evidence" right={close}><p className="muted">{overlay ? overlay.original.slice(0, 220) : ''}</p><div className="row"><button className="btn sm" onClick={() => overlay && actions.open(overlay.id)}>Open analysis</button></div></Card>;
    if (node.kind === 'incident') {
      const inc = incOf(node.full); const cl = g.clusters.find(c => c.incidentIds.includes(inc.id));
      return (
        <Card title={<span className="mono">{inc.id}</span>} icon={<TypeIcon type="incident" />} right={close}>
          <div className="row wrap-r"><Synthetic /><Sev s={inc.severity} /><span className="pill info">{catLabel(inc.category)}</span></div>
          <dl className="kv" style={{ marginTop: 12 }}><dt>Date</dt><dd>{inc.date}</dd><dt>Score</dt><dd>{inc.score}/100</dd><dt>Campaign</dt><dd>{cl ? `${cl.id} (${cl.incidentIds.length} incidents)` : 'Isolated incident'}</dd><dt>Origin</dt><dd>{inc.origin === 'synthetic' ? 'Synthetic demo record' : 'Analyst-added (this browser)'}</dd></dl>
          <div className="divider" /><div className="tag">Scam DNA · {inc.dna.code}</div><DnaStrand dna={inc.dna} compact />
          <div className="tag" style={{ margin: '6px 0' }}>Identifiers</div>
          {Object.entries(inc.entities).filter(([t]) => t !== 'org').flatMap(([t, vs]) => vs!.map(v => { const id = `ent:${t}:${v}`; const n = g.nodes.find(x => x.id === id); return n && <div className="ent" key={id} style={{ cursor: 'pointer' }} onClick={() => actions.selectIncident(id)}><span className="t" style={{ color: TYPE_COLOR[t as EntityType] }}>{TYPE_NAME[t as EntityType]}</span><span className="v">{n.full}</span><span className="c">{n.incidents.length > 1 ? `×${n.incidents.length}` : ''}</span></div>; }))}
          <div className="tag" style={{ margin: '12px 0 6px' }}>Message (plain text)</div><div className="msgbox" style={{ marginTop: 0 }}>{inc.message}</div>
        </Card>
      );
    }
    const incs = node.incidents.map(incOf); const cats = [...new Set(incs.map(i => i.category))];
    return (
      <Card title={<span className="row"><TypeIcon type={node.type as EntityType} />{TYPE_NAME[node.type as EntityType]}</span>} right={close}>
        <div className="mono" style={{ fontSize: 14, wordBreak: 'break-all', userSelect: 'all' }}>{node.full}</div>
        <div className="row wrap-r" style={{ marginTop: 10 }}><Synthetic /><span className="pill neutral">appears in {node.incidents.length} incident{node.incidents.length === 1 ? '' : 's'}</span>{cats.length > 1 && <span className="pill MEDIUM">bridges {cats.length} categories</span>}{node.isNew && <span className="pill info">new — not in database</span>}</div>
        {node.incidents.length >= 2 && <div className="notice warn" style={{ marginTop: 12 }}><LuTarget size={16} /><div><b>Pivot identifier.</b> {KBaction(node.type as EntityType)}</div></div>}
        <div className="tag" style={{ margin: '14px 0 6px' }}>Linked incidents</div>
        {incs.map(i => <div className="lead" key={i.id} style={{ marginBottom: 8 }} onClick={() => actions.selectIncident(`inc:${i.id}`)} role="button" tabIndex={0}><div className="row"><b className="mono">{i.id}</b><Sev s={i.severity} /></div><div className="dim" style={{ fontSize: 12 }}>{catLabel(i.category)} · {i.date}</div></div>)}
        <p className="dim" style={{ fontSize: 12 }}>Demo data: a shared identifier is a lead to corroborate, not a verdict about its real-world owner.</p>
      </Card>
    );
  }
}
const KBaction = (t: EntityType) => ({ upi: 'Request a VPA freeze/hold via the PSP & bank nodal officer.', phone: 'Request subscriber details and call records via lawful process.', bank_account: 'Request lien/freeze and account-opening KYC.', email: 'Send a preservation request to the mail provider.', domain: 'File registrar abuse + hosting takedown requests.', url: 'Capture in a sandbox and submit to takedown feeds.', short_url: 'Resolve the redirect chain in a sandbox.', ip: 'Request hosting logs; look for co-hosted domains.' } as Record<string, string>)[t] ?? 'Corroborate and watch-list.';
void KB;
