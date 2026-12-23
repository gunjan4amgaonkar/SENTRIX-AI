import { useMemo, useState } from 'react';
import { LuSiren, LuPhoneCall, LuCopy, LuCircleCheck, LuSquare, LuSquareCheck, LuFileText, LuInfo } from 'react-icons/lu';
import { Card, catLabel, TYPE_NAME } from './kit';
import { actions, useStore } from './store';

// "I already paid" mode: a first-hour action plan + a ready complaint draft. General guidance only; no <a> anywhere (links are plain text).
const WHAT: { id: string; label: string; said: string }[] = [
  { id: 'money', label: 'I sent money (UPI / bank transfer)', said: 'transferred money to the fraudster' },
  { id: 'otp', label: 'I shared an OTP, PIN or card details', said: 'shared an OTP / PIN / card details' },
  { id: 'app', label: 'I installed an app (APK) or gave remote access', said: 'installed an app / gave remote access to my phone' },
  { id: 'login', label: 'I clicked a link or entered a login', said: 'clicked a link and entered my login details' },
  { id: 'docs', label: 'I shared Aadhaar / PAN / ID documents', said: 'shared my ID documents (Aadhaar / PAN)' },
];
interface Step { id: string; title: string; detail: string }
const buildSteps = (w: Set<string>): Step[] => {
  const s: Step[] = [
    { id: 'call1930', title: 'Call 1930 right now', detail: "National Cyber Crime Helpline. Report immediately: the sooner you report, the better the chance that a transfer can be held. Keep the amount, time and transaction ID ready." },
    { id: 'bank', title: 'Call your bank or UPI app support', detail: 'Ask them to block or hold the transaction and secure your account. Use the number on your card or inside the official app, never a number from the scam message.' },
  ];
  if (w.has('money')) s.push({ id: 'txn', title: 'Note the transaction details', detail: 'Write down the transaction ID (UTR), amount, date and time, and the receiver UPI ID or account. Screenshot the payment receipt.' });
  if (w.has('otp')) s.push({ id: 'otp', title: 'Lock down your card and UPI', detail: 'Block the card, change your UPI PIN and net-banking password, and ask the bank to review recent activity.' });
  if (w.has('app')) s.push({ id: 'app', title: 'Remove the app and cut access', detail: 'Switch on airplane mode, uninstall the unknown app or any remote-access app, then change your passwords from a different, clean device.' });
  if (w.has('login')) s.push({ id: 'login', title: 'Change exposed passwords', detail: 'Change the password of the account you entered, anywhere it is reused, enable 2-step verification and log out of all devices.' });
  if (w.has('docs')) s.push({ id: 'docs', title: 'Protect your ID documents', detail: 'Tell your bank, lock Aadhaar biometrics from the official UIDAI app or site, and keep an eye out for loans or SIM connections you did not take.' });
  s.push({ id: 'evidence', title: 'Save the evidence, delete nothing', detail: 'Keep chats, call logs, the message text and screenshots. Do not reply to the fraudster again.' });
  s.push({ id: 'portal', title: 'File the complaint on cybercrime.gov.in', detail: 'Use the draft below. You can also visit the nearest cyber police station.' });
  s.push({ id: 'recovery', title: 'Beware of "recovery" offers', detail: 'Nobody can promise to get your money back for a fee. Anyone who contacts you offering that is likely another scammer.' });
  return s;
};

export function Emergency() {
  const s = useStore(); const a = s.history.find(h => h.id === s.currentId) ?? s.history[0] ?? null;
  const [what, setWhat] = useState<Set<string>>(new Set(['money'])); const [done, setDone] = useState<Set<string>>(new Set());
  const [f, setF] = useState({ amount: '', when: '', txn: '', bank: '' }); const [copied, setCopied] = useState('');
  const steps = useMemo(() => buildSteps(what), [what]);
  const toggle = (set: Set<string>, id: string, fn: (n: Set<string>) => void) => { const n = new Set(set); n.has(id) ? n.delete(id) : n.add(id); fn(n); };
  const defang = (t: string) => t.replace(/https?:\/\//gi, m => m.replace(/t/gi, 'x'));
  const draft = useMemo(() => {
    const ids = a ? a.entities.filter(e => e.type !== 'org').map(e => `- ${TYPE_NAME[e.type]}: ${e.display}`) : [];
    const said = WHAT.filter(w => what.has(w.id)).map(w => w.said);
    const lines = [
      'To: Cyber Crime Cell / National Cyber Crime Reporting Portal', `Subject: Complaint about online fraud${a ? ' (' + catLabel(a.category.primary.id) + ')' : ''}`, '',
      `Date and time of incident: ${f.when || '____'}`, `Amount lost: ${f.amount ? 'Rs. ' + f.amount : '____'}`, `Transaction ID / UTR: ${f.txn || '____'}`, `Bank / UPI app used: ${f.bank || '____'}`, '',
      'What happened:', `I received a suspicious message or call${a ? ' (' + catLabel(a.category.primary.id) + ')' : ''}. I ${said.length ? said.join(', and ') : 'was targeted'}.`,
      ...(a ? ['', 'Message received (links defanged):', '"' + defang(a.original.replace(/\s+/g, ' ').trim().slice(0, 500)) + '"'] : []),
      '', 'Fraudster identifiers:', ...(ids.length ? ids : ['- ____']),
      ...(a ? ['', `Automated assessment (SENTINEL AI): ${a.score.severity} risk, ${a.score.total}/100, Scam DNA ${a.dna.code}`] : []),
      '', 'I request that my complaint be registered, that the bank be asked to hold the funds, and that action be taken against these identifiers.', '', 'Name: ____', 'Phone: ____',
    ];
    return lines.join('\n');
  }, [a, what, f]);
  const copy = (key: string, t: string) => navigator.clipboard?.writeText(t).then(() => { setCopied(key); setTimeout(() => setCopied(''), 1500); }).catch(() => {});
  const nDone = steps.filter(x => done.has(x.id)).length;
  const inp = { width: '100%' } as const;
  const onKey = (fn: () => void) => (e: React.KeyboardEvent) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); } };
  return (
    <div className="wrap" data-testid="emergency">
      <div className="page-head"><h2>I already paid or shared my details</h2><p>Stay calm. The first hour matters most. Tell us what happened and follow the steps, then copy a ready complaint draft.</p></div>
      <div className="grid" style={{ gap: 16 }}>
        <div className="callout">
          <div className="row"><LuSiren size={20} color="#ffb4bb" /><b>Call 1930 now (National Cyber Crime Helpline)</b><span className="sp" />
            <button className="btn primary" onClick={() => { window.location.href = 'tel:1930'; }} data-testid="call-1930"><LuPhoneCall size={15} /> Call 1930</button></div>
        </div>
        <Card title="1 · What happened?" icon={<LuInfo size={16} />}>
          <div className="row wrap-r">{WHAT.map(w => (
            <div key={w.id} role="checkbox" aria-checked={what.has(w.id)} tabIndex={0} className={`choice chip${what.has(w.id) ? ' on' : ''}`} onClick={() => toggle(what, w.id, setWhat)} onKeyDown={onKey(() => toggle(what, w.id, setWhat))} data-testid={`what-${w.id}`}>
              {what.has(w.id) ? <LuSquareCheck size={15} /> : <LuSquare size={15} />} {w.label}</div>))}</div>
        </Card>
        <Card title={`2 · Your action plan (${nDone}/${steps.length} done)`} icon={<LuCircleCheck size={16} />}>
          <div className="grid" style={{ gap: 10 }}>{steps.map((st, i) => (
            <div key={st.id} role="checkbox" aria-checked={done.has(st.id)} tabIndex={0} className={`choice step${done.has(st.id) ? ' done' : ''}`} onClick={() => toggle(done, st.id, setDone)} onKeyDown={onKey(() => toggle(done, st.id, setDone))} data-testid={`step-${st.id}`}>
              {done.has(st.id) ? <LuSquareCheck size={18} /> : <LuSquare size={18} />}
              <span><b>{i + 1}. {st.title}</b><br /><span className="muted" style={{ fontSize: 13 }}>{st.detail}</span></span></div>))}</div>
        </Card>
        <Card title="3 · Complaint draft" icon={<LuFileText size={16} />} right={<button className="btn primary sm" onClick={() => copy('draft', draft)} data-testid="copy-draft">{copied === 'draft' ? <LuCircleCheck size={14} /> : <LuCopy size={14} />} {copied === 'draft' ? 'Copied' : 'Copy draft'}</button>}>
          {a ? <div className="notice good" style={{ marginBottom: 10 }}><LuCircleCheck size={16} /><div>Using your latest analysis ({a.id}). Fraudster identifiers are filled in automatically.</div></div>
            : <div className="notice warn" style={{ marginBottom: 10 }}><LuInfo size={16} /><div>No analysis yet. <button className="btn sm" onClick={() => actions.go('analyze')}>Analyze the message first</button> to auto-fill the fraudster identifiers.</div></div>}
          <div className="grid g2" style={{ gap: 10, marginBottom: 10 }}>
            <input className="input" style={inp} placeholder="Amount lost (Rs.)" value={f.amount} onChange={e => setF({ ...f, amount: e.target.value })} aria-label="Amount lost" />
            <input className="input" style={inp} placeholder="Date and time" value={f.when} onChange={e => setF({ ...f, when: e.target.value })} aria-label="Date and time" />
            <input className="input" style={inp} placeholder="Transaction ID / UTR" value={f.txn} onChange={e => setF({ ...f, txn: e.target.value })} aria-label="Transaction ID" />
            <input className="input" style={inp} placeholder="Bank / UPI app used" value={f.bank} onChange={e => setF({ ...f, bank: e.target.value })} aria-label="Bank or UPI app" />
          </div>
          <pre className="mono" style={{ whiteSpace: 'pre-wrap', margin: 0, fontSize: 12.5 }} data-testid="draft">{draft}</pre>
          <p className="muted" style={{ fontSize: 12, marginBottom: 0 }}>General guidance, not legal advice. Check numbers and portals on official government and bank sites.</p>
        </Card>
      </div>
    </div>
  );
}
