import { useEffect, useRef, useState } from 'react';
import { LuClipboardPaste, LuEraser, LuImagePlus, LuRadar, LuSparkles, LuCpu, LuBrain, LuLock, LuCircleCheck, LuTriangleAlert, LuInfo } from 'react-icons/lu';
import samples from '../../shared/samples.json';
import { validateInput, MAX_INPUT } from '../engine';
import { Card } from './kit';
import { Results } from './Results';
import { actions, useStore } from './store';
import { llmOcr } from './api';

const STAGES = ['Normalizing & re-fanging input', 'Extracting entities (contact · financial · web · impersonated)', 'Scoring threat indicators', 'Matching against case database', 'Deriving Scam DNA & campaign links'];
const SAMPLES = samples as { id: string; title: string; channel: string; tag: string; text: string }[];

export function Analyze() {
  const s = useStore(); const text = s.draft; const [busy, setBusy] = useState(false); const [stage, setStage] = useState(0); const [err, setErr] = useState<string | null>(null);
  const [touched, setTouched] = useState(false); const [active, setActive] = useState<string | null>(null); const resRef = useRef<HTMLDivElement>(null);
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

  const fileRef = useRef<HTMLInputElement>(null); const [reading, setReading] = useState(false); const [thumb, setThumb] = useState<string | null>(null);
  // Screenshot -> downscale in the browser (max 1600px JPEG) -> Gemini vision transcribes it -> text lands in the box -> normal Level-1 analysis.
  const readImage = async (file: File | undefined) => {
    if (!file) return;
    if (!/^image\/(png|jpe?g|webp)$/i.test(file.type)) { actions.toast('Please choose a JPG, PNG or WebP image.'); return; }
    if (file.size > 12 * 1024 * 1024) { actions.toast('That image is too large (max 12 MB).'); return; }
    setReading(true); setErr(null);
    try {
      const dataUrl: string = await new Promise((res, rej) => { const fr = new FileReader(); fr.onload = () => res(String(fr.result)); fr.onerror = () => rej(new Error('Could not read the file')); fr.readAsDataURL(file); });
      const img: HTMLImageElement = await new Promise((res, rej) => { const im = new Image(); im.onload = () => res(im); im.onerror = () => rej(new Error('That file is not a readable image')); im.src = dataUrl; });
      const k = Math.min(1, 1600 / Math.max(img.width, img.height)); const w = Math.max(1, Math.round(img.width * k)), h = Math.max(1, Math.round(img.height * k));
      const cv = document.createElement('canvas'); cv.width = w; cv.height = h; const cx = cv.getContext('2d'); if (!cx) throw new Error('Image processing is not available');
      cx.fillStyle = '#fff'; cx.fillRect(0, 0, w, h); cx.drawImage(img, 0, 0, w, h);
      const jpeg = cv.toDataURL('image/jpeg', 0.85); setThumb(jpeg);
      const r = await llmOcr(jpeg.slice(jpeg.indexOf(',') + 1), 'image/jpeg');
      const joined = (text.trim() ? text.trim() + '\n\n' : '') + r.text; actions.setDraft(joined.slice(0, MAX_INPUT * 2)); setActive(null);
      actions.toast('Text read from the screenshot. Check it, then press Analyze Evidence.');
    } catch (e) { setThumb(null); setErr(e instanceof Error ? e.message : 'Could not read the screenshot.'); }
    finally { setReading(false); if (fileRef.current) fileRef.current.value = ''; }
  };

  const paste = async () => { try { const t = await navigator.clipboard.readText(); if (t) { actions.setDraft(t.slice(0, MAX_INPUT * 2)); setActive(null); } else actions.toast('Clipboard is empty.'); } catch { actions.toast('Clipboard access was blocked — paste with Ctrl/⌘+V instead.'); } };

  return (
    <div className="wrap">
      <div className="page-head"><h2>Analyze Evidence</h2><p>Paste a suspicious SMS, WhatsApp message, email, transaction alert, investment pitch or URL. Extraction and scoring run entirely in your browser — nothing is sent anywhere, and no link is ever opened.</p></div>
      <div className="grid" style={{ gap: 16 }}>
        <Card title="Evidence ingestion" icon={<LuRadar size={16} />} right={<span className="row"><span className="pill info"><LuCpu size={12} /> Level 1 · in-browser engine</span><span className={`pill ${s.health?.llm?.configured ? 'info' : 'neutral'}`}><LuBrain size={12} /> Level 2 · {s.health?.llm?.configured ? 'LLM ready' : 'LLM off'}</span></span>}>
          <div className="evidence-box">
            <label htmlFor="ev" className="sr">Suspicious communication</label>
            <textarea id="ev" data-testid="evidence-input" value={text} spellCheck={false} placeholder={'Paste suspicious text here — e.g. an SMS about an electricity bill, a WhatsApp investment pitch, a "KYC update" email, a bank alert, or a copied link…'}
              onChange={e => { actions.setDraft(e.target.value); setActive(null); setErr(null); }} onKeyDown={e => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') run(text); }} aria-invalid={touched && !v.ok} />
            <div className="evidence-meta">
              <span className={`counter mono${text.length > MAX_INPUT ? ' over' : ''}`} data-testid="counter">{text.length.toLocaleString()} / {MAX_INPUT.toLocaleString()} chars</span>
              <span><LuLock size={12} style={{ verticalAlign: -1 }} /> Untrusted input · rendered as plain text only</span>
              <span className="sp" /><span className="dim">Ctrl/⌘ + Enter to analyze</span>
            </div>
            {(err || (touched && !v.ok)) && <div className="notice bad" style={{ marginTop: 10 }} role="alert" data-testid="validation"><LuTriangleAlert size={16} /><div>{err ?? v.error}</div></div>}
            {v.warning && <div className="notice warn" style={{ marginTop: 10 }}><LuInfo size={16} /><div>{v.warning}</div></div>}
          </div>
          <div className="row wrap-r" style={{ marginTop: 14 }}>
            <button className="btn primary" onClick={() => run(text)} disabled={busy} data-testid="analyze-btn"><LuSparkles size={15} /> {busy ? 'Analyzing…' : 'Analyze Evidence'}</button>
            <button className="btn" onClick={paste} data-testid="paste-btn"><LuClipboardPaste size={15} /> Paste</button>
            <button className="btn" onClick={() => fileRef.current?.click()} disabled={reading} data-testid="upload-btn"><LuImagePlus size={15} /> {reading ? 'Reading screenshot…' : 'Upload screenshot'}</button>
            <input ref={fileRef} type="file" accept="image/png,image/jpeg,image/webp" hidden data-testid="upload-input" onChange={e => { void readImage(e.target.files?.[0]); }} />
            <button className="btn ghost" onClick={() => { actions.setDraft(''); setActive(null); setErr(null); setTouched(false); }} disabled={!text} data-testid="clear-btn"><LuEraser size={15} /> Clear</button>
          </div>
          <div className="notice" style={{ marginTop: 10 }} data-testid="upload-note"><LuInfo size={16} /><div>
            {thumb && <img src={thumb} alt="Uploaded screenshot preview" style={{ float: 'right', width: 56, height: 56, objectFit: 'cover', borderRadius: 8, marginLeft: 10 }} />}
            <b>Screenshot upload is optional.</b> It sends the image to Google Gemini only to read the text (it is not stored and no link in it is ever opened). Pasting text stays 100% in your browser.</div></div>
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
