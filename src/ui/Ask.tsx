import { useMemo, useState } from 'react';
import { LuMessageCircleQuestion, LuSearch, LuExternalLink, LuPhoneCall, LuShieldCheck } from 'react-icons/lu';
import { Card } from './kit';
import { CHAKSHU_URL, CYBERCRIME_URL, openOfficial, call1930 } from './Official';

// "Ask SENTINEL": answers come ONLY from this fixed set of guidance (no model, no guessing, works offline).
// `src` says where each answer comes from: facts about official channels are labelled with the channel; the rest is general safety guidance.
type Link = 'chakshu' | 'cyber' | 'call';
interface QA { id: string; q: string; k: string[]; steps: string[]; src: string; links?: Link[] }
const SRC_CHAKSHU = 'Sanchar Saathi (Department of Telecommunications)';
const SRC_I4C = 'National Cyber Crime Reporting Portal and 1930 helpline (I4C, Ministry of Home Affairs)';
const SRC_GEN = 'General safety guidance';

const KB: QA[] = [
  { id: 'report-attempt', q: 'How do I report a scam call, SMS or WhatsApp message?', k: ['report', 'complain', 'chakshu', 'sanchar saathi', 'suspicious call', 'spam', 'fraud call', 'fraud message'], src: SRC_CHAKSHU, links: ['chakshu'],
    steps: ['If you only received it and lost nothing, report it on Chakshu (Sanchar Saathi).', 'It covers suspected fraud sent by call, SMS or WhatsApp. Banks say you can report messages from the last 30 days.', 'Keep the number, the time and a screenshot ready before you fill the form.', 'If you already lost money or shared details, do not wait: call 1930 instead.'] },
  { id: 'lost-money', q: 'I lost money to a scam. What do I do right now?', k: ['lost money', 'paid', 'sent money', 'transferred', 'money gone', 'got cheated', 'cheated', 'deducted', 'already paid', 'scammed'], src: SRC_I4C, links: ['call', 'cyber'],
    steps: ['Call 1930 right now. The sooner you report, the better the chance a transfer can be held.', 'Then file the complaint on cybercrime.gov.in with the acknowledgement you get.', 'Call your bank or UPI app support using the number on your card or in the official app.', 'Keep the transaction ID, amount, time, receiver UPI ID and screenshots. Delete nothing.'] },
  { id: 'helpline', q: 'What is 1930?', k: ['1930', 'helpline', 'cyber crime number', 'cybercrime number', 'emergency number'], src: SRC_I4C, links: ['call'],
    steps: ['1930 is the national cyber crime helpline for financial fraud.', 'You give a few details and get an acknowledgement number, then complete the complaint on cybercrime.gov.in.', 'Use it fast after a fraudulent payment.'] },
  { id: 'otp', q: 'I shared my OTP or card details. What now?', k: ['otp', 'pin', 'cvv', 'card details', 'shared my', 'gave my', 'password'], src: SRC_GEN, links: ['call', 'cyber'],
    steps: ['Call your bank at once and ask them to block the card and UPI.', 'Change your UPI PIN, net-banking password and any reused password.', 'Call 1930 if any money has moved or if you are not sure.', 'Remember: a real bank or any official never asks for your OTP or PIN.'] },
  { id: 'digital-arrest', q: 'Someone on a video call says I am under digital arrest.', k: ['digital arrest', 'arrest', 'police call', 'cbi', 'customs officer', 'narcotics', 'video call police', 'parcel drugs', 'warrant'], src: SRC_GEN, links: ['call', 'chakshu'],
    steps: ['There is no such thing as a "digital arrest". Police and agencies do not arrest or question people over a video call.', 'Hang up. Do not stay on the call and do not pay "to clear your name".', 'Do not share your Aadhaar, bank details or OTP.', 'If you already paid, call 1930. If not, report the number on Chakshu.'] },
  { id: 'upi-receive', q: 'Someone says to enter my UPI PIN to receive money.', k: ['upi pin', 'receive money', 'collect request', 'scan qr', 'qr code', 'refund', 'accidentally sent', 'wrong transfer'], src: SRC_GEN, links: ['call'],
    steps: ['You never enter a UPI PIN to receive money. A PIN is only for sending.', 'Decline any collect request you did not expect.', 'Scanning a QR code is also for paying, not for receiving.', 'If you already entered your PIN and money left, call 1930.'] },
  { id: 'kyc', q: 'A message says my bank KYC or account will be blocked.', k: ['kyc', 'account blocked', 'account suspended', 'bank message', 'update pan', 'sbi', 'hdfc', 'icici', 'bank account'], src: SRC_GEN, links: ['chakshu'],
    steps: ['Do not tap the link or call the number in the message.', 'Open your bank\'s own app or website, or visit the branch, and check there.', 'Banks do not ask for OTP, PIN or full card details over SMS or calls.', 'Report the message on Chakshu so the sender can be acted on.'] },
  { id: 'job', q: 'A job or task offer asks me to pay a fee or earn per task.', k: ['job', 'task', 'work from home', 'part time', 'earn money', 'like videos', 'registration fee', 'deposit', 'telegram group', 'salary'], src: SRC_GEN, links: ['chakshu'],
    steps: ['A real employer does not charge you to get hired or ask for a deposit.', 'Paying small amounts to "unlock" tasks and bigger returns is a known trap.', 'Do not move the chat to Telegram or send ID documents.', 'If you paid, call 1930. If not, report the number on Chakshu.'] },
  { id: 'prize', q: 'I won a lottery, prize or gift. Is it real?', k: ['lottery', 'prize', 'won', 'winner', 'lucky draw', 'gift', 'reward', 'kbc', 'cashback'], src: SRC_GEN,
    steps: ['You cannot win a draw you never entered.', 'Real prizes never need a fee, a tax payment or your bank details first.', 'Do not click the link or install any "reward" app.'] , links: ['chakshu'] },
  { id: 'apk', q: 'I installed an unknown app or gave remote access (AnyDesk, TeamViewer).', k: ['apk', 'install', 'app', 'anydesk', 'teamviewer', 'remote access', 'screen share', 'quicksupport'], src: SRC_GEN, links: ['call'],
    steps: ['Turn on airplane mode now so the person loses access.', 'Uninstall the unknown app and any remote-access app.', 'Use a different, clean phone to change your bank and email passwords.', 'Call your bank and 1930 if any money moved.'] },
  { id: 'blackmail', q: 'Someone is blackmailing me with photos or videos (sextortion).', k: ['blackmail', 'sextortion', 'nude', 'photos', 'threat', 'leak', 'viral', 'morph', 'video call recorded'], src: SRC_I4C, links: ['call', 'cyber'],
    steps: ['Do not pay. Paying usually leads to more demands.', 'Stop replying. Take screenshots of the chat, the profile and the number.', 'Report on cybercrime.gov.in or call 1930. Chakshu also accepts reports of sextortion calls.', 'Tell someone you trust. You are not at fault.'] },
  { id: 'sim', q: 'How do I check which SIM cards are in my name?', k: ['sim', 'mobile connections', 'my name', 'aadhaar sim', 'number in my name', 'tafcop', 'connections'], src: SRC_CHAKSHU, links: ['chakshu'],
    steps: ['Sanchar Saathi has a service to know the mobile connections registered in your name.', 'Open sancharsaathi.gov.in, check the list, and report any number you do not use.'] },
  { id: 'lost-phone', q: 'My phone was lost or stolen. How do I block it?', k: ['lost phone', 'stolen', 'block phone', 'imei', 'ceir', 'lost mobile'], src: SRC_CHAKSHU, links: ['chakshu'],
    steps: ['Sanchar Saathi has a service to block a lost or stolen handset using its IMEI.', 'Also ask your operator to block the SIM and tell your bank to secure UPI.'] },
  { id: 'support', q: 'I found a customer care number on Google. Is it safe?', k: ['customer care', 'helpline number', 'google number', 'support number', 'toll free', 'refund call', 'courier'], src: SRC_GEN,
    steps: ['Fake customer care numbers are often placed on search results.', 'Use the number printed on your card, bill or inside the official app.', 'A real support agent never asks you to install an app or share an OTP.'], links: ['call'] },
  { id: 'check-message', q: 'Is this message or link safe?', k: ['safe', 'link', 'message', 'check', 'genuine', 'real or fake', 'fake', 'url', 'sms'], src: SRC_GEN,
    steps: ['Open Analyze Evidence in SENTINEL and paste the message. It checks it in your browser and never opens the link.', 'When in doubt, do not tap the link or reply. Contact the company through its official app or website.'] },
  { id: 'electricity', q: 'A message says my electricity will be cut tonight.', k: ['electricity', 'power cut', 'bill', 'disconnect', 'meter', 'discom'], src: SRC_GEN, links: ['chakshu'],
    steps: ['Do not call the number or pay using the link.', 'Check your bill in the official app or website of your electricity company.', 'Report the message on Chakshu.'] },
];

const SUGGESTED = ['I lost money to a scam', 'Is this message safe?', 'Digital arrest call', 'I shared my OTP', 'Report a scam SMS', 'What is 1930?'];

const norm = (t: string) => t.toLowerCase().replace(/[^a-z0-9\s]/g, ' ').replace(/\s+/g, ' ').trim();
function rank(query: string): { qa: QA; score: number }[] {
  const t = ' ' + norm(query) + ' ';
  if (t.trim().length < 3) return [];
  return KB.map(qa => {
    let score = 0;
    for (const k of qa.k) { const nk = norm(k); if (nk && t.includes(' ' + nk) || (nk.length > 3 && t.includes(nk))) score += nk.includes(' ') ? 3 : 2; }
    if (norm(qa.q) === t.trim()) score += 10;
    return { qa, score };
  }).filter(r => r.score > 0).sort((x, y) => y.score - x.score);
}

export function Ask() {
  const [q, setQ] = useState(''); const [asked, setAsked] = useState('');
  const ranked = useMemo(() => (asked ? rank(asked) : []), [asked]);
  const best = ranked[0]?.qa ?? null; const related = ranked.slice(1, 4).map(r => r.qa);
  const go = (t: string) => { setQ(t); setAsked(t); };
  const act = (l: Link) => l === 'chakshu'
    ? <button key={l} type="button" className="btn" onClick={() => openOfficial(CHAKSHU_URL)}><LuExternalLink size={15} /> Open Chakshu</button>
    : l === 'cyber'
      ? <button key={l} type="button" className="btn" onClick={() => openOfficial(CYBERCRIME_URL)}><LuExternalLink size={15} /> Open cybercrime.gov.in</button>
      : <button key={l} type="button" className="btn danger" onClick={call1930}><LuPhoneCall size={15} /> Call 1930</button>;
  return (
    <div className="wrap" data-testid="ask-page">
      <div className="page-head"><h2>Ask SENTINEL</h2><p>Short, practical answers about scam calls, messages and what to do next. Answers come from a fixed set of official and general safety guidance, never from guesses.</p></div>
      <Card title="Your question" icon={<LuMessageCircleQuestion size={16} />}>
        <form className="row" style={{ gap: 10, flexWrap: 'wrap' }} onSubmit={e => { e.preventDefault(); setAsked(q); }}>
          <input className="input" style={{ flex: '1 1 260px', minHeight: 44, padding: '0 14px' }} value={q} onChange={e => setQ(e.target.value)} placeholder="For example: I shared my OTP with a caller" aria-label="Your question" maxLength={300} data-testid="ask-input" />
          <button type="submit" className="btn primary" data-testid="ask-btn"><LuSearch size={15} /> Ask</button>
        </form>
        <div className="row wrap-r" style={{ marginTop: 12, gap: 8 }} data-testid="ask-chips">{SUGGESTED.map(s => <button key={s} type="button" className="chip-btn" onClick={() => go(s)}>{s}</button>)}</div>
      </Card>
      {asked && (
        <div style={{ marginTop: 16 }} data-testid="ask-answer">
          {best ? (
            <Card title={best.q} icon={<LuShieldCheck size={16} />}>
              <ol className="recs" style={{ margin: 0, paddingLeft: 20 }}>{best.steps.map((s, i) => <li key={i} style={{ margin: '6px 0' }}>{s}</li>)}</ol>
              {best.links && <div className="row wrap-r" style={{ marginTop: 14, gap: 8 }}>{best.links.map(act)}</div>}
              <div className="tag" style={{ marginTop: 14 }} data-testid="ask-source">Source: {best.src}</div>
              {related.length > 0 && <div style={{ marginTop: 14 }}><div className="tag" style={{ marginBottom: 6 }}>Related questions</div><div className="row wrap-r" style={{ gap: 8 }}>{related.map(r => <button key={r.id} type="button" className="chip-btn" onClick={() => go(r.q)}>{r.q}</button>)}</div></div>}
            </Card>
          ) : (
            <Card title="I am not sure about that one" icon={<LuMessageCircleQuestion size={16} />}>
              <p style={{ margin: 0 }}>I only answer from guidance I can stand behind, and I do not have a good answer for this. Try one of the example questions, or use the official channels:</p>
              <ul className="recs"><li>Money already lost or details shared: call 1930 and file at cybercrime.gov.in.</li><li>Scam call, SMS or WhatsApp that did not cost you anything: report it on Chakshu.</li></ul>
              <div className="row wrap-r" style={{ marginTop: 10, gap: 8 }}>{(['call', 'cyber', 'chakshu'] as Link[]).map(act)}</div>
            </Card>
          )}
        </div>
      )}
      <p className="dim" style={{ fontSize: 12, marginTop: 14 }}>SENTINEL AI is not a government service. In an emergency, call 1930.</p>
    </div>
  );
}
