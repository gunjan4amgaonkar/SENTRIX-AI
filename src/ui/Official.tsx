import { useEffect, useMemo, useState } from 'react';
import { LuFlag, LuX, LuCopy, LuCircleCheck, LuExternalLink, LuPhoneCall, LuInfo } from 'react-icons/lu';
import { catLabel, TYPE_NAME } from './kit';
import type { AnalysisResult } from '../engine';

// Official reporting channels (public government sites). Nothing is sent from here: the person copies the text and opens the site themselves.
export const CHAKSHU_URL = 'https://sancharsaathi.gov.in/sfc/';
export const CYBERCRIME_URL = 'https://cybercrime.gov.in/';
export const openOfficial = (url: string) => { window.open(url, '_blank', 'noopener,noreferrer'); };
export const call1930 = () => { window.location.href = 'tel:1930'; };

const defang = (t: string) => t.replace(/https?:\/\//gi, m => m.replace(/t/gi, 'x'));

export function buildReport(a: AnalysisResult): string {
  const ids = a.entities.filter(e => e.type !== 'org').map(e => `- ${TYPE_NAME[e.type]}: ${defang(e.display)}`);
  const msg = defang(a.original.replace(/\s+/g, ' ').trim().slice(0, 600));
  return [
    'Suspected fraud communication',
    `Type of scam: ${catLabel(a.category.primary.id)}`,
    `Received on: ${new Date(a.createdAt).toLocaleDateString('en-IN')}`,
    '',
    ids.length ? 'Suspicious identifiers (links written with hxxp so they are not clickable):' : 'No phone number, UPI ID or link was found in the message.',
    ...ids,
    '',
    'Message text (links written with hxxp so they are not clickable):',
    msg,
  ].join('\n');
}

export function ReportOfficially({ a }: { a: AnalysisResult }) {
  const [open, setOpen] = useState(false); const [copied, setCopied] = useState(false);
  const text = useMemo(() => buildReport(a), [a]);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('keydown', onKey); return () => document.removeEventListener('keydown', onKey);
  }, [open]);
  const copy = () => { navigator.clipboard?.writeText(text).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1600); }).catch(() => {}); };
  return (
    <>
      <button type="button" className="btn" onClick={() => setOpen(true)} data-testid="report-officially"><LuFlag size={15} /> Report officially</button>
      {open && (
        <div className="ro-bg" onClick={() => setOpen(false)} data-testid="report-sheet">
          <div className="ro-sheet" role="dialog" aria-modal="true" aria-label="Report this officially" onClick={e => e.stopPropagation()}>
            <div className="ro-head"><b><LuFlag size={16} /> Report this officially</b><button type="button" className="btn ghost sm" onClick={() => setOpen(false)} aria-label="Close"><LuX size={16} /></button></div>
            <div className="ro-note"><LuInfo size={16} /><div><b>Which one to use?</b> Chakshu (Department of Telecommunications) is for a scam that was only attempted. If money is lost or details were shared, call <b>1930</b> and file at cybercrime.gov.in.</div></div>
            <div className="tag" style={{ margin: '14px 0 6px' }}>Copy-ready report</div>
            <pre className="mono ro-pre" data-testid="report-text">{text}</pre>
            <div className="ro-actions">
              <button type="button" className="btn primary" onClick={copy} data-testid="report-copy">{copied ? <LuCircleCheck size={15} /> : <LuCopy size={15} />} {copied ? 'Copied' : 'Copy report text'}</button>
              <button type="button" className="btn" onClick={() => openOfficial(CHAKSHU_URL)} data-testid="open-chakshu"><LuExternalLink size={15} /> Open Chakshu</button>
              <button type="button" className="btn" onClick={() => openOfficial(CYBERCRIME_URL)} data-testid="open-cybercrime"><LuExternalLink size={15} /> Open cybercrime.gov.in</button>
              <button type="button" className="btn danger" onClick={call1930}><LuPhoneCall size={15} /> Call 1930</button>
            </div>
            <p className="dim" style={{ fontSize: 12, margin: '12px 0 0' }}>SENTINEL AI is not a government service and sends nothing for you. You paste this text into the official site yourself.</p>
          </div>
        </div>
      )}
    </>
  );
}
