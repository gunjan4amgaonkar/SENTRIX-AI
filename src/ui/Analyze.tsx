import { useEffect, useRef, useState } from 'react';
import { LuClipboardPaste, LuEraser, LuRadar, LuSparkles, LuCpu, LuBrain, LuLock, LuCircleCheck, LuTriangleAlert, LuInfo } from 'react-icons/lu';
import samples from '../../shared/samples.json';
import { validateInput, MAX_INPUT } from '../engine';
import { Card } from './kit';
import { Results } from './Results';
import { actions, useStore } from './store';

const STAGES = ['Normalizing & re-fanging input', 'Extracting entities (contact · financial · web · impersonated)', 'Scoring threat indicators', 'Matching against case database', 'Deriving Scam DNA & campaign links'];
const SAMPLES = samples as { id: string; title: string; channel: string; tag: string; text: string }[];

export function Analyze() {
  const s = useStore(); const text = s.draft; const [busy, setBusy] = useState(false); const [stage, setStage] = useState(0); const [err, setErr] = useState<string | null>(null);
  const [touched, setTouched] = useState(false); const [active, setActive] = useState<string | null>(null); const resRef = useRef<HTMLDivElement>(null); const inputRef = useRef<HTMLTextAreaElement>(null);
  const current = s.history.find(h => h.id === s.currentId) ?? null;
  const v = validateInput(text);

  const run = (t: string) => {
    const val = validateInput(t); setTouched(true);
    if (!val.ok) { setErr(val.error ?? null); return; }
    setErr(null); setBusy(true); setStage(0);
    actions.run(t); // the real analysis completes immediately; the stage ticker below is the processing state
    let i = 0; const iv = setInterval(() => { i++; setStage(i); if (i >= STAGES.length) { clearInterval(iv); setTimeout(() => { setBusy(false); resRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }); }, 180); } }, 150);
  };
  useEffect(() => { if (s.autorun) { actions.consumeAutorun(); run(s.draft); } /* eslint-disable-next-line */ }, [s.autorun]);

  const paste = async () => {
    try {
      const t = await navigator.clipboard.readText();
      if (t) { actions.setDraft(t.slice(0, MAX_INPUT * 2)); setActive(null); setErr(null); actions.toast('Pasted from clipboard.'); }
      else actions.toast('Clipboard is empty.');
    } catch {
      inputRef.current?.focus();
      actions.toast('Tap and hold the text box above, then tap Paste.');
    }
  };

  return (
    <div className="wrap">
      <div className="page-head"><h2>Analyze Evidence</h2><p>Paste a suspicious SMS, WhatsApp message, email, transaction alert, investment pitch or URL. Extraction and scoring run entirely in your browser — nothing is sent anywhere, and no link is ever opened.</p></div>
      <div className="grid" style={{ gap: 16 }}>
        <Card title="Evidence ingestion" icon={<LuRadar size={16} />} right={<span className="row wrap-r"><span className="pill info"><LuCpu size={12} /> Level 1 · in-browser engine</span><span className={`pill ${s.health?.llm?.configured ? 'info' : 'neutral'}`}><LuBrain size={12} /> Level 2 · {s.health?.llm?.configured ? 'LLM ready' : 'LLM off'}</span></span>}>
          <div className="evidence-box">
            <label htmlFor="ev" className="sr">Suspicious communication</label>
            <textarea ref={inputRef} id="ev" data-testid="evidence-input" value={text} spellCheck={false} autoComplete="off" autoCorrect="off" autoCapitalize="off" placeholder={'Paste suspicious text here — e.g. an SMS about an electricity bill, a WhatsApp investment pitch, a "KYC update" email, a bank alert, or a copied link…'}
              onChange={e => { actions.setDraft(e.target.value); setActive(null); setErr(null); }} onKeyDown={e => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') run(text); }} aria-invalid={touched && !v.ok} />
            <div className="evidence-meta">
              <span className={`counter mono${text.length > MAX_INPUT ? ' over' : ''}`} data-testid="counter">{text.length.toLocaleString()} / {MAX_INPUT.toLocaleString()} chars</span>
              <span><LuLock size={12} style={{ verticalAlign: -1 }} /> Untrusted input · rendered as plain text only</span>
              <span className="sp" /><span className="dim kbd-hint">Ctrl/⌘ + Enter to analyze</span>
            </div>
            {(err || (touched && !v.ok)) && <div className="notice bad" style={{ marginTop: 10 }} role="alert" data-testid="validation"><LuTriangleAlert size={16} /><div>{err ?? v.error}</div></div>}
            {v.warning && <div className="notice warn" style={{ marginTop: 10 }}><LuInfo size={16} /><div>{v.warning}</div></div>}
          </div>
          <div className="row wrap-r analyze-actions" style={{ marginTop: 14 }}>
            <button className="btn primary" onClick={() => run(text)} disabled={busy} data-testid="analyze-btn"><LuSparkles size={15} /> {busy ? 'Analyzing…' : 'Analyze Evidence'}</button>
            <button className="btn" onClick={paste} data-testid="paste-btn"><LuClipboardPaste size={15} /> Paste</button>
            <button className="btn ghost" onClick={() => { actions.setDraft(''); setActive(null); setErr(null); setTouched(false); }} disabled={!text} data-testid="clear-btn"><LuEraser size={15} /> Clear</button>
          </div>
          <div className="divider" />
          <div className="tag" style={{ marginBottom: 8 }}>Sample evidence (synthetic)</div>
          <div className="samples" data-testid="samples">
            {SAMPLES.map(sm => <button key={sm.id} className={`chip-btn${active === sm.id ? ' on' : ''}`} title={`${sm.channel} · ${sm.tag}`} onClick={() => { actions.setDraft(sm.text); setActive(sm.id); setErr(null); }}>{sm.title}</button>)}
          </div>
          {active && <div className="dim" style={{ fontSize: 12.5, marginTop: 8 }}>Expected: {SAMPLES.find(x => x.id === active)!.tag}</div>}
        </Card>

        {busy && (
          <Card flat><div className="stages" role="status" aria-live="polite" data-testid="processing">
            {STAGES.map((st, i) => <div key={st} className={`stage ${i < stage ? 'done' : i === stage ? 'run' : ''}`}><span className="dot" />{st}{i < stage && <LuCircleCheck size={14} color="#34d399" />}</div>)}
          </div></Card>
        )}
        <div ref={resRef} style={{ scrollMarginTop: 12 }}>
          {!busy && current && <Results a={current} />}
          {!busy && !current && <div className="empty card flat"><LuRadar size={34} /><div><b>No analysis yet</b></div><div>Pick a sample above (or paste your own) and press <b>Analyze Evidence</b>.</div></div>}
        </div>
      </div>
    </div>
  );
}
