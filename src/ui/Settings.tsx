import { useEffect } from 'react';
import { LuCpu, LuBrain, LuServer, LuLock, LuDatabase, LuTrash2, LuCircleCheck, LuCircleX, LuRefreshCw } from 'react-icons/lu';
import { ENGINE_VERSION, KB } from '../engine';
import { Card, Synthetic } from './kit';
import { actions, getDb, useStore } from './store';

const Row = ({ ok, label, detail }: { ok: boolean | null; label: string; detail: React.ReactNode }) => <div className="row" style={{ padding: '7px 0', borderBottom: '1px dashed var(--line)', alignItems: 'flex-start' }}>{ok === null ? <span style={{ width: 16 }} /> : ok ? <LuCircleCheck size={16} color="#34d399" style={{ marginTop: 2 }} /> : <LuCircleX size={16} color="#8e9cc0" style={{ marginTop: 2 }} />}<div><b style={{ fontSize: 13.5 }}>{label}</b><div className="muted" style={{ fontSize: 12.8 }}>{detail}</div></div></div>;

export function Settings() {
  const s = useStore(); const h = s.health; useEffect(() => { actions.checkBackend(); }, []);
  return (
    <div className="wrap">
      <div className="page-head"><h2>Settings &amp; System Status</h2><p>What is running, what is optional, and what protects you when you handle hostile content.</p></div>
      <div className="grid g2">
        <Card title="Analysis engines" icon={<LuCpu size={16} />}>
          <Row ok label="Level 1 — deterministic engine (in-browser)" detail={`v${ENGINE_VERSION} · ${KB.rules.length} rules · ${KB.orgs.length} organisations · works offline, no API, no network.`} />
          <Row ok={!!h?.ok} label="Backend service (optional)" detail={h?.ok ? (h.mode === 'serverless' ? 'Connected · serverless functions (Level 2 proxy). History stays in this browser.' : `Connected · engine v${h.engine_version} · ${h.stored_analyses ?? 0} analyses stored server-side.`) : 'Not running. The app is fully functional without it. Start with `npm run server` for persistence and Level 2.'} />
          <Row ok={!!h?.llm?.configured} label="Level 2 — LLM structured extraction (bonus)" detail={h?.llm?.configured ? `Configured: ${h.llm.provider} / ${h.llm.model}. Output is schema-validated; entities must appear verbatim; it can never override Level 1.` : 'Not configured — set GEMINI_API_KEY (or GROQ_API_KEY) on the server. Nothing is simulated when it is off.'} />
          <div style={{ marginTop: 12 }}><button className="btn sm" onClick={() => actions.checkBackend()}><LuRefreshCw size={14} /> Re-check backend</button></div>
        </Card>
        <Card title="Security sandbox" icon={<LuLock size={16} />}>
          <Row ok label="Links are neutral text" detail="Submitted URLs are shown defanged (hxxp / [.]); the app contains no <a> for evidence, no iframe, no dangerouslySetInnerHTML." />
          <Row ok label="Strict Content-Security-Policy" detail="default-src 'none'; scripts only from this origin; connect-src 'self'; frame-src 'none'; object-src 'none'; form-action 'none'. Even a hypothetical XSS could not call out or navigate." />
          <Row ok label="No network request is made for evidence" detail="Analysis is local. No URL is fetched, resolved or previewed; no DNS lookups occur." />
          <Row ok label="Parameterised persistence" detail="Backend uses bound SQL parameters and Pydantic validation; client uses JSON storage only." />
        </Card>
        <Card title="Case database" icon={<LuDatabase size={16} />} right={<Synthetic />}>
          <p className="muted" style={{ marginTop: 0 }}>{getDb().length} records: 12 synthetic demo reports + {s.analyst.length} analyst-added. Synthetic records are fabricated for demonstration and contain no real-world intelligence.</p>
          <button className="btn danger sm" disabled={!s.analyst.length} onClick={() => { actions.resetAnalyst(); actions.toast('Analyst-added records removed.'); }}><LuTrash2 size={14} /> Remove analyst-added records</button>
        </Card>
        <Card title="Browser data" icon={<LuServer size={16} />}>
          <p className="muted" style={{ marginTop: 0 }}>{s.history.length} analyses stored in this browser (localStorage).</p>
          <button className="btn danger sm" disabled={!s.history.length} onClick={() => { actions.clearHistory(); actions.toast('History cleared.'); }}><LuTrash2 size={14} /> Clear history</button>
        </Card>
      </div>
    </div>
  );
}
