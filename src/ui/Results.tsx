import { useMemo, useState } from 'react';
import { LuTriangleAlert, LuFingerprint, LuNetwork, LuSearch, LuListChecks, LuBrain, LuDatabase, LuDownload, LuFileJson, LuCopy, LuPlus, LuCircleCheck, LuShieldCheck, LuScale, LuUsers, LuCpu, LuInfo, LuCircleAlert, LuRefreshCw } from 'react-icons/lu';
import { buildGraph, defang, TYPE_LABEL, KB } from '../engine';
import type { AnalysisResult, Entity, EntityClass } from '../engine';
import { ReportOfficially } from './Official';
import { Card, Gauge, Sev, Bar, DnaStrand, TypeIcon, Synthetic, CLASS_LABEL, TYPE_COLOR, catLabel, confTone, fmtDate } from './kit';
import { NetworkGraph } from './NetworkGraph';
import { actions, getDb, useStore } from './store';
import { downloadBlob, downloadReport } from './pdf';
import { LuSiren } from 'react-icons/lu';

// ---------------------------------------------------------------------------
// Sandbox: evidence is rendered ONLY as React text nodes (auto-escaped). There is no <a>, no
// dangerouslySetInnerHTML, no iframe anywhere. Web targets are defanged (hxxp / [.]) in the view.
// ---------------------------------------------------------------------------
function Annotated({ a }: { a: AnalysisResult }) {
  const segs = useMemo(() => {
    const t = a.text; const cuts = new Set<number>([0, t.length]);
    const ents = a.entities.flatMap(e => e.spans.map(s => ({ s, e }))); const inds = a.indicators.flatMap(h => h.spans.map(s => ({ s, h })));
    for (const x of [...ents, ...inds]) { cuts.add(Math.max(0, x.s[0])); cuts.add(Math.min(t.length, x.s[1])); }
    const xs = [...cuts].sort((p, q) => p - q); const out: { text: string; ent?: Entity; ind?: string }[] = [];
    for (let i = 0; i < xs.length - 1; i++) {
      const [s, e] = [xs[i], xs[i + 1]]; if (s === e) continue;
      const ent = ents.filter(x => x.s[0] <= s && x.s[1] >= e).sort((p, q) => p.s[1] - p.s[0] - (q.s[1] - q.s[0]))[0]?.e;
      const ind = inds.find(x => x.s[0] <= s && x.s[1] >= e)?.h.label;
      out.push({ text: t.slice(s, e), ent, ind });
    }
    return out;
  }, [a]);
  const safe = (s: string) => s.replace(/https?:\/\//gi, m => m.replace(/t/gi, 'x'));
  return (
    <div className="evidence-view" data-testid="evidence-view">
      {segs.map((g, i) => {
        const web = g.ent && ['url', 'domain', 'short_url', 'ip', 'email'].includes(g.ent.type);
        const txt = web ? defang(g.text) : safe(g.text);
        if (g.ent) return <span key={i} className={`hl ${g.ent.cls}${g.ind ? ' ind-u' : ''}`} title={`${TYPE_LABEL[g.ent.type]} → ${g.ent.display}`}>{txt}</span>;
        if (g.ind) return <span key={i} className="ind-u" title={g.ind}>{txt}</span>;
        return <span key={i}>{txt}</span>;
      })}
    </div>
  );
}

function EntitiesPanel({ a }: { a: AnalysisResult }) {
  const classes: EntityClass[] = ['contact', 'financial', 'web', 'impersonated'];
  return (
    <>
      <div className="ent-cols">
        {classes.map(c => {
          const list = a.entities.filter(e => e.cls === c);
          return (
            <div className="ent-group" key={c} data-testid={`ent-${c}`}>
              <h4>{CLASS_LABEL[c]}<span className="pill neutral">{list.length}</span></h4>
              {!list.length && <div className="dim" style={{ fontSize: 12.5 }}>None found</div>}
              {list.map(e => {
                const h = a.entityHistory.find(x => x.entity.id === e.id);
                return (
                  <div className="ent" key={e.id}>
                    <span className="t" style={{ color: TYPE_COLOR[e.type] }}><TypeIcon type={e.type} size={12} /> {TYPE_LABEL[e.type].split(' ')[0]}</span>
                    <span className="v">{e.display}{h && <span className="seen" title={h.warning}>seen in {h.incidents.length}</span>}
                      {e.notes.slice(0, 2).map((n, i) => <span className="n" key={i}>{n}</span>)}
                    </span>
                    <span className="c">{Math.round(e.confidence * 100)}%{e.count > 1 ? ` ×${e.count}` : ''}</span>
                  </div>
                );
              })}
            </div>
          );
        })}
      </div>
      {a.ambiguous.length > 0 && (
        <div className="notice warn" style={{ marginTop: 12 }}><LuCircleAlert size={16} />
          <div><b>Ambiguous strings (excluded from matching):</b> {a.ambiguous.map((x, i) => <span key={i} className="ev">{defang(x.raw)}</span>)}
            <div className="muted" style={{ marginTop: 4 }}>{a.ambiguous[0].reason}.</div></div></div>
      )}
      {a.extraction.normalization.refanged > 0 && <div className="notice" style={{ marginTop: 10 }}><LuInfo size={16} /><div>Defanged input detected ({a.extraction.normalization.refanged} substitutions such as <span className="mono">hxxp</span> / <span className="mono">[.]</span>) — re-fanged for extraction only; never opened.</div></div>}
    </>
  );
}

function Breakdown({ a }: { a: AnalysisResult }) {
  const max = Math.max(30, ...a.score.breakdown.map(b => b.points));
  return (
    <>
      <div data-testid="risk-breakdown">
        {a.score.breakdown.map(b => (
          <div className="rb" key={b.group}><span style={{ color: b.points ? undefined : 'var(--dim)' }}>{b.group}</span><Bar value={b.points} max={max} tone={b.points >= 24 ? 'red' : b.points >= 12 ? 'amber' : undefined} /><span className="p">{b.points}</span></div>
        ))}
      </div>
      <div className="divider" />
      <table className="ledger" aria-label="Score ledger">
        <thead><tr><th>Scoring factor</th><th>Type</th><th className="n">Pts</th></tr></thead>
        <tbody>
          {a.score.factors.map((f, i) => <tr key={i}><td>{f.label}</td><td className="dim">{f.kind}</td><td className={`n ${f.points > 0 ? 'pos' : f.points < 0 ? 'neg' : ''}`}>{f.points > 0 ? '+' : ''}{f.points}</td></tr>)}
          <tr className="total"><td colSpan={2}>Raw sum → {a.score.raw > KB.thresholds.compress_above ? 'diminishing-returns above 70 → ' : ''}final score</td><td className="n">{a.score.raw} → {a.score.total}</td></tr>
        </tbody>
      </table>
      <p className="dim" style={{ fontSize: 12, margin: '10px 0 0' }}>Bands: LOW &lt; {KB.thresholds.medium} ≤ MEDIUM &lt; {KB.thresholds.high} ≤ HIGH. Every point above is produced by a named rule — no language model is involved in this score.</p>
    </>
  );
}

function MatchPanel({ a }: { a: AnalysisResult }) {
  if (!a.matches.length) return <div className="notice"><LuInfo size={16} /><div><b>No related incidents in the case database.</b><div className="muted">None of the extracted identifiers or message patterns match the 12 seeded synthetic reports. This is not evidence that the message is legitimate.</div></div></div>;
  return (
    <div data-testid="matches">
      {a.matches.map(m => (
        <div className={`match${m.kind === 'pattern' ? ' pat' : ''}`} key={m.incident.id} data-testid="match-card">
          <div className="row wrap-r"><b className="mono">{m.incident.id}</b><span className="pill info">{catLabel(m.incident.category)}</span><Sev s={m.incident.severity} /><Synthetic /><span className="sp" /><span className="dim">{m.incident.date}</span></div>
          <div className="row" style={{ marginTop: 10 }}><div className="sp"><Bar value={m.confidence * 100} tone={confTone(m.confidence)} /></div><b className="mono">{Math.round(m.confidence * 100)}%</b><span className="pill neutral">{m.kind === 'identifier' ? 'identifier match' : 'pattern only'}</span></div>
          <p style={{ margin: '8px 0 0', fontSize: 13 }}>{m.explanation}</p>
          <details style={{ marginTop: 8 }}><summary className="muted" style={{ cursor: 'pointer', fontSize: 12.5 }}>Matching evidence &amp; confidence math</summary>
            <table className="ledger" style={{ marginTop: 6 }}><tbody>{m.breakdown.map((b, i) => <tr key={i}><td>{b.label}</td><td className="n">{b.weight}</td></tr>)}
              <tr className="total"><td>Combined (noisy-OR: 1 − Π(1 − wᵢ))</td><td className="n">{m.confidence}</td></tr></tbody></table>
            <div className="msgbox">{m.incident.message}</div></details>
        </div>
      ))}
    </div>
  );
}

function MiniGraph({ a }: { a: AnalysisResult }) {
  const [sel, setSel] = useState<string | null>(null);
  const g = useMemo(() => {
    const full = buildGraph(getDb(), { entities: a.entities, matches: a.matches, label: 'This evidence' });
    const keep = new Set<string>(['evi:current']); for (const e of full.edges) if (e.kind === 'observed') keep.add(e.target);
    for (const m of a.matches) keep.add(`inc:${m.incident.id}`);
    return { nodes: full.nodes.filter(n => keep.has(n.id)), edges: full.edges.filter(e => keep.has(e.source) && keep.has(e.target)) };
  }, [a]);
  return (
    <div>
      <div className="stage-box" style={{ height: 330 }}><NetworkGraph nodes={g.nodes} edges={g.edges} clusters={[]} selectedId={sel} onSelect={setSel} compact /></div>
      <div className="row" style={{ marginTop: 10 }}><span className="dim" style={{ fontSize: 12.5 }}>Cyan dashed = identifiers observed in this message · solid = recorded in a case. Dashed outline = identifier not yet in the database.</span><span className="sp" />
        <button className="btn sm" onClick={() => actions.go('network')}><LuNetwork size={14} /> Open full network</button></div>
    </div>
  );
}

function LlmPanel({ a }: { a: AnalysisResult }) {
  const s = useStore(); const res = s.llm[a.id]; const h = s.health;
  const configured = h?.ok && h.llm?.configured;
  return (
    <div data-testid="llm-panel">
      <div className="row wrap-r" style={{ marginBottom: 10 }}><span className="pill info"><LuCpu size={12} /> Level 1 · deterministic · in-browser · ACTIVE</span>
        <span className={`pill ${configured ? 'info' : 'neutral'}`}><LuBrain size={12} /> Level 2 · LLM · {configured ? `${h!.llm!.provider} / ${h!.llm!.model}` : 'not configured'}</span></div>
      {!configured && <div className="notice"><LuInfo size={16} /><div><b>Level 2 is optional and currently off.</b> The analysis above is complete without it. To enable contextual LLM reasoning, set <span className="mono">GEMINI_API_KEY</span> (or <span className="mono">GROQ_API_KEY</span>) on the server. {h?.ok ? '' : 'The Level 2 service is not reachable right now.'}</div></div>}
      {configured && !res && <div className="row"><button className="btn" onClick={() => actions.runLlm(a)}><LuBrain size={15} /> Run Level 2 contextual analysis</button><span className="dim" style={{ fontSize: 12.5 }}>Sends only this message text to your configured LLM provider. Output is validated and can never override Level 1.</span></div>}
      {res && 'error' in res && res.error === '__loading' && <div className="row"><LuRefreshCw className="spin" size={16} /> Asking the model for structured JSON…</div>}
      {res && 'error' in res && res.error !== '__loading' && <div className="notice bad"><LuTriangleAlert size={16} /><div><b>Level 2 unavailable:</b> {res.error}. Level 1 results are unaffected.<div style={{ marginTop: 6 }}><button className="btn sm" onClick={() => actions.runLlm(a)}>Retry</button></div></div></div>}
      {res && !('error' in res) && (
        <div className="grid" style={{ gap: 12 }}>
          <div className="notice demo"><LuBrain size={16} /><div><b>LLM-derived · advisory.</b> {res.disclaimer}</div></div>
          <div><span className="tag">Contextual reasoning</span><p style={{ margin: '4px 0 0' }}>{res.rationale}</p></div>
          {res.suggested_category && <div className="row wrap-r"><span className="tag">Suggested category</span><span className="pill info">{catLabel(res.suggested_category)}</span><span className={`pill ${res.category_agrees ? 'LOW' : 'MEDIUM'}`}>{res.category_agrees ? 'agrees with Level 1' : 'differs from Level 1 (Level 1 kept)'}</span></div>}
          {res.contextual_entities.length > 0 && <div><span className="tag">Contextual entities (must appear verbatim in the message)</span>{res.contextual_entities.map((e, i) => <div className="ent" key={i}><span className="t">{e.type}</span><span className="v">{defang(e.value)}<span className="n">{e.reason}</span></span><span className="c">{e.verbatim ? 'verified ✓' : ''}</span></div>)}</div>}
          {res.ambiguous_resolutions.length > 0 && <div><span className="tag">Ambiguous strings interpreted</span>{res.ambiguous_resolutions.map((x, i) => <div className="ent" key={i}><span className="t">?</span><span className="v">{defang(x.raw)}<span className="n">{x.interpretation}</span></span><span className="c">{Math.round(x.confidence * 100)}%</span></div>)}</div>}
          {res.contextual_risks.length > 0 && <div><span className="tag">Contextual risk indicators</span><ul className="recs">{res.contextual_risks.map((r, i) => <li key={i}>{r}</li>)}</ul></div>}
          {res.rejected.length > 0 && <div className="notice warn"><LuShieldCheck size={16} /><div><b>Guardrail rejected {res.rejected.length} model claim(s)</b> (not in the message / conflicts with deterministic facts):<ul className="recs">{res.rejected.map((r, i) => <li key={i}><span className="mono">{defang(r.value)}</span> — {r.why}</li>)}</ul></div></div>}
        </div>
      )}
    </div>
  );
}

export function Results({ a }: { a: AnalysisResult }) {
  const s = useStore(); const sevTone = a.score.severity; const [copied, setCopied] = useState(false);
  const prior = s.history.find(h => h.id !== a.id && h.text.toLowerCase().replace(/\s+/g, ' ').trim() === a.text.toLowerCase().replace(/\s+/g, ' ').trim() && h.createdAt < a.createdAt);
  const conn = a.explanation.find(e => e.startsWith('Potential connection detected'));
  const added = getDb().some(i => i.message.toLowerCase().replace(/\s+/g, ' ').trim() === a.text.toLowerCase().replace(/\s+/g, ' ').trim());
  const summary = () => `SENTINEL AI — ${a.score.severity} (${a.score.total}/100) · ${catLabel(a.category.primary.id)}\n${conn ?? 'No case-database connection found.'}\nEntities: ${a.entities.filter(e => e.type !== 'org').map(e => `${e.type}=${e.display}`).join(', ') || 'none'}\nDNA: ${a.dna.code}`;
  return (
    <div className="grid" style={{ gap: 16 }} data-testid="results">
      <Card flat>
        <div className="verdict">
          <Gauge score={a.score.total} severity={sevTone} />
          <div>
            <div className="row wrap-r"><span data-testid="severity"><Sev s={sevTone} /></span><span className="tag">Threat severity</span><span className="sp" /><span className="dim mono" style={{ fontSize: 12 }}>{a.id} · {fmtDate(a.createdAt)}</span></div>
            <h2 style={{ fontSize: 22, margin: '8px 0 4px' }} data-testid="category">{catLabel(a.category.primary.id)}</h2>
            <div className="muted" style={{ fontSize: 13 }}>{a.category.others.length ? `Also resembles: ${a.category.others.map(o => `${o.label} (${Math.round(o.share * 100)}%)`).join(' · ')}` : 'Single dominant category'} · {a.score.confidenceReason}</div>
            <div className="row wrap-r" style={{ marginTop: 14 }}>
              <button className="btn primary" onClick={() => downloadReport(a, s.llm[a.id] && !('error' in s.llm[a.id]) ? (s.llm[a.id] as any) : null).catch(e => actions.toast('PDF failed: ' + e))} data-testid="export-pdf"><LuDownload size={15} /> Export PDF report</button>
              <button className="btn danger" onClick={() => actions.open(a.id, 'emergency')} data-testid="already-paid"><LuSiren size={15} /> I already paid</button>
              <ReportOfficially a={a} />
              <button className="btn" disabled={added} onClick={() => { const err = actions.addToCaseDb(a); actions.toast(err ?? 'Added to case database as an analyst record — future submissions will match against it.'); }} data-testid="add-case"><LuPlus size={15} /> {added ? 'In case database' : 'Add to case database'}</button>
              <button className="btn" onClick={() => downloadBlob(JSON.stringify({ ...a, extraction: undefined }, null, 2), `${a.id}.json`, 'application/json')}><LuFileJson size={15} /> JSON</button>
              <button className="btn ghost" onClick={() => { navigator.clipboard?.writeText(summary()).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500); }).catch(() => {}); }}>{copied ? <LuCircleCheck size={15} /> : <LuCopy size={15} />} {copied ? 'Copied' : 'Copy summary'}</button>
            </div>
          </div>
        </div>
      </Card>

      {conn && (
        <div className="callout" data-testid="connection-callout">
          <div className="row"><LuTriangleAlert size={18} color="#ffb4bb" /><b>{conn}</b><span className="sp" /><Synthetic /></div>
          <ul>{a.matchWarnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
          {a.clusterIds.length > 0 && <div style={{ marginTop: 8, fontSize: 12.5, color: '#f3c4c9' }}>Belongs to campaign cluster{a.clusterIds.length > 1 ? 's' : ''}: <b>{a.clusterIds.join(', ')}</b>{a.clusterIds.length > 1 ? ' — this message BRIDGES multiple clusters.' : ''}</div>}
        </div>
      )}
      {prior && <div className="notice warn"><LuCircleAlert size={16} /><div><b>Duplicate evidence:</b> identical text was already analyzed on {fmtDate(prior.createdAt)} ({prior.id}).</div></div>}
      {a.duplicateOf && <div className="notice warn"><LuCircleAlert size={16} /><div><b>Duplicate incident:</b> this exact message is already recorded as {a.duplicateOf} in the case database.</div></div>}
      {a.extraction.normalization.truncated && <div className="notice warn"><LuCircleAlert size={16} /><div>Input was truncated to the first 10,000 characters for analysis.</div></div>}

      <Card title="Evidence — annotated" icon={<LuSearch size={16} />} right={<span className="pill neutral">neutral text · links defanged · nothing is clickable</span>}>
        <Annotated a={a} />
        <div className="legend">
          <span><i style={{ background: 'rgba(76,141,255,.5)' }} />Contact</span><span><i style={{ background: 'rgba(52,211,153,.5)' }} />Financial</span><span><i style={{ background: 'rgba(229,96,110,.55)' }} />Web target</span><span><i style={{ background: 'rgba(155,140,255,.55)' }} />Impersonated entity</span>
          <span><i style={{ background: 'none', borderBottom: '2px dotted #f2b33d', borderRadius: 0 }} />Scam-pattern phrase</span>
        </div>
      </Card>

      <div className="grid g2">
        <Card title="Risk breakdown — fully explainable" icon={<LuScale size={16} />}><Breakdown a={a} /></Card>
        <Card title={`Detected scam patterns (${a.indicators.length})`} icon={<LuListChecks size={16} />}>
          {!a.indicators.length && <div className="notice good"><LuShieldCheck size={16} /><div>No recognised scam patterns, risky link traits or credential requests.</div></div>}
          <div data-testid="indicators">
            {[...a.indicators].sort((x, y) => y.points - x.points).map(h => (
              <div className="ind" key={h.id + h.evidence[0]}>
                <h4>{h.label}<span className="pts">+{h.points}</span></h4>
                <p>{h.why}</p>
                {h.evidence.map((e, i) => <span className="ev" key={i}>{e}</span>)}
              </div>
            ))}
          </div>
        </Card>
      </div>

      <Card title="Extracted & normalized entities" icon={<LuFingerprint size={16} />} right={<span className="pill neutral">{a.entities.length} entities · 4 classes</span>}><EntitiesPanel a={a} /></Card>

      <div className="grid g2">
        <Card title="Scam DNA" icon={<LuFingerprint size={16} />} right={<span className="pill info mono">{a.dna.code}</span>}>
          <DnaStrand dna={a.dna} />
          <p className="muted" style={{ fontSize: 12.5, margin: '4px 0 0' }}>The identifier-free genome of this scam. Different phone numbers or UPI IDs, same kit → same code. {a.matches.some(m => m.pattern.sameDna) ? 'This code is shared with matched incidents.' : 'No case-database incident shares this exact genome.'}</p>
        </Card>
        <Card title="Why this is suspicious" icon={<LuTriangleAlert size={16} />}>
          <ul className="why">{a.explanation.map((e, i) => <li key={i}><LuTriangleAlert size={14} /><span>{e}</span></li>)}</ul>
        </Card>
      </div>

      <div className="grid g-main">
        <Card title={`Related incidents (${a.matches.length})`} icon={<LuDatabase size={16} />} right={<Synthetic />}><MatchPanel a={a} /></Card>
        <Card title="Scam DNA Network — this evidence" icon={<LuNetwork size={16} />}><MiniGraph a={a} /></Card>
      </div>

      <div className="grid g2">
        <Card title="Recommended action — recipient" icon={<LuUsers size={16} />}><ul className="recs">{a.recommendations.user.map((r, i) => <li key={i}>{r}</li>)}</ul></Card>
        <Card title="Recommended action — investigator" icon={<LuShieldCheck size={16} />}><ul className="recs">{a.recommendations.investigator.map((r, i) => <li key={i}>{r}</li>)}</ul></Card>
      </div>

      <Card title="Analysis engines — Level 1 / Level 2" icon={<LuBrain size={16} />}><LlmPanel a={a} /></Card>
    </div>
  );
}
