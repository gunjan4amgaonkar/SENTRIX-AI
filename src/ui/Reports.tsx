import { useState } from 'react';
import { LuDownload, LuPrinter, LuFileText, LuFileJson } from 'react-icons/lu';
import { TYPE_LABEL } from '../engine';
import { Card, catLabel, fmtDate, SEV_COLOR } from './kit';
import { actions, useStore } from './store';
import { downloadReport, downloadBlob } from './pdf';

export function Reports() {
  const s = useStore(); const [sel, setSel] = useState(s.currentId ?? s.history[0]?.id ?? '');
  const a = s.history.find(h => h.id === sel) ?? s.history[0] ?? null; const llm = a ? s.llm[a.id] : undefined;
  return (
    <div className="wrap">
      <div className="page-head"><h2>Investigation Reports</h2><p>Generate a professional, shareable PDF for any analysis — including the extracted entities, the explainable score ledger, matched incidents and recommended actions. PDFs are produced locally in your browser.</p></div>
      {!a ? <div className="empty card flat"><LuFileText size={34} /><div><b>No analyses to report on</b></div><div>Analyze evidence first, then return here.</div><div style={{ marginTop: 12 }}><button className="btn primary" onClick={() => actions.go('analyze')}>Go to Analyze</button></div></div> : (
        <>
          <div className="row wrap-r no-print" style={{ marginBottom: 14 }}>
            <select value={a.id} onChange={e => setSel(e.target.value)} style={{ width: 'min(420px, 100%)' }} aria-label="Analysis to report">{s.history.map(h => <option key={h.id} value={h.id}>{h.id} · {h.score.severity} {h.score.total} · {h.original.slice(0, 40).replace(/\s+/g, ' ')}</option>)}</select>
            <span className="sp" />
            <button className="btn primary" onClick={() => downloadReport(a, llm && !('error' in llm) ? llm : null).catch(e => actions.toast('PDF failed: ' + e))} data-testid="report-pdf"><LuDownload size={15} /> Download PDF</button>
            <button className="btn" onClick={() => window.print()}><LuPrinter size={15} /> Print</button>
            <button className="btn" onClick={() => downloadBlob(JSON.stringify({ ...a, extraction: undefined }, null, 2), `${a.id}.json`, 'application/json')}><LuFileJson size={15} /> JSON</button>
          </div>
          <div className="report-paper" data-testid="report-preview">
            <div style={{ display: 'flex', alignItems: 'baseline', gap: 12 }}><h1>SENTINEL AI — Evidence Investigation Report</h1></div>
            <div style={{ color: '#58627c' }}>Report {a.id} · generated {fmtDate(a.createdAt)} · engine {a.engine.name} v{a.engine.version} ({a.engine.mode})</div>
            <h2>Verdict</h2>
            <p><span className="sev" style={{ background: SEV_COLOR[a.score.severity] }}>{a.score.severity}</span> &nbsp; <b style={{ fontSize: 16 }}>{a.score.total}/100</b> &nbsp; {catLabel(a.category.primary.id)} · DNA <span className="m">{a.dna.code}</span></p>
            {a.explanation.slice(0, 4).map((e, i) => <p key={i} style={{ margin: '3px 0' }}>• {e}</p>)}
            {a.matchWarnings.map((w, i) => <p key={i} style={{ margin: '3px 0', color: '#b3263a', fontWeight: 600 }}>⚠ {w}</p>)}
            <h2>Evidence (defanged)</h2><div className="m" style={{ background: '#e9eef9', padding: 8, borderRadius: 4, whiteSpace: 'pre-wrap' }}>{a.text.replace(/https?:\/\//gi, m => m.replace(/t/gi, 'x'))}</div>
            <h2>Extracted entities</h2>
            <table><tbody>{a.entities.map(e => <tr key={e.id}><td style={{ width: 130 }}>{TYPE_LABEL[e.type]}</td><td className="m">{e.display}</td><td style={{ width: 60 }}>{Math.round(e.confidence * 100)}%</td></tr>)}{!a.entities.length && <tr><td>None</td></tr>}</tbody></table>
            <h2>Score ledger</h2>
            <table><tbody>{a.score.factors.map((f, i) => <tr key={i}><td>{f.label}</td><td style={{ width: 50, textAlign: 'right' }}>{f.points > 0 ? '+' : ''}{f.points}</td></tr>)}<tr><td><b>Raw → final</b></td><td style={{ textAlign: 'right' }}><b>{a.score.raw} → {a.score.total}</b></td></tr></tbody></table>
            <h2>Related incidents (synthetic demo database)</h2>
            {!a.matches.length ? <p>No related incidents found.</p> : <table><tbody>{a.matches.map(m => <tr key={m.incident.id}><td className="m" style={{ width: 120 }}>{m.incident.id}</td><td>{catLabel(m.incident.category)}</td><td style={{ width: 160 }}>{Math.round(m.confidence * 100)}% · {m.kind}</td></tr>)}</tbody></table>}
            <h2>Recommended actions</h2>
            {[...a.recommendations.user.slice(0, 3), ...a.recommendations.investigator.slice(0, 3)].map((r, i) => <p key={i} style={{ margin: '3px 0' }}>• {r}</p>)}
            <p style={{ color: '#58627c', marginTop: 14, fontSize: 11 }}>This preview is abridged — the PDF contains every section. Case-database matches use SYNTHETIC demo data and are leads, not proof. No real-world identifier is asserted to be fraudulent.</p>
          </div>
        </>
      )}
    </div>
  );
}
