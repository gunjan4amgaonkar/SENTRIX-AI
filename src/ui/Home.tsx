import React from 'react';
import { LuRadar, LuSiren, LuPhoneCall, LuLayoutDashboard, LuNetwork, LuDatabase, LuHistory, LuFileText, LuSettings, LuChevronRight, LuShieldCheck, LuDownload, LuSmartphone, LuClipboardPaste } from 'react-icons/lu';
import { actions, useStore } from './store';
import type { Route } from './store';
import { catLabel } from './kit';
import { MAX_INPUT } from '../engine';
import { installApp, useInstalled, inGuardApp } from '../installbtn';

const GUARD_APK_PAGE = 'https://github.com/gunjan4amgaonkar/SENTRIX-AI/releases/tag/android-latest';

// Mobile start screen: one obvious action, one emergency action, and every other feature one tap away (nothing hidden in a menu).
const TILES: { id: Route; icon: React.ReactNode; title: string; hint: string; tone: string }[] = [
  { id: 'dashboard', icon: <LuLayoutDashboard size={22} />, title: 'Dashboard', hint: 'The big picture of scams', tone: 'a' },
  { id: 'network', icon: <LuNetwork size={22} />, title: 'Scam DNA Network', hint: 'See which scams are linked', tone: 'b' },
  { id: 'history', icon: <LuHistory size={22} />, title: 'Evidence History', hint: 'Everything you analyzed', tone: 'c' },
  { id: 'incidents', icon: <LuDatabase size={22} />, title: 'Incident Intelligence', hint: 'Browse reported scams', tone: 'd' },
  { id: 'reports', icon: <LuFileText size={22} />, title: 'Reports', hint: 'Download a PDF report', tone: 'e' },
  { id: 'settings', icon: <LuSettings size={22} />, title: 'Settings', hint: 'AI and app options', tone: 'f' },
];
const press = (fn: () => void) => ({ role: 'button' as const, tabIndex: 0, onClick: fn, onKeyDown: (e: React.KeyboardEvent) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); } } });

// One tap: read what the user just copied (for example a WhatsApp message) and check it straight away.
const pasteAndCheck = async () => {
  try {
    const t = (await navigator.clipboard.readText()).trim();
    if (!t) { actions.toast('Nothing copied yet. Copy the message first, then tap again.'); return; }
    actions.demo(t.slice(0, MAX_INPUT * 2));
  } catch { actions.go('analyze'); actions.toast('Your browser blocked clipboard access. Paste the message in the box instead.'); }
};

export function Home() {
  const s = useStore(); const last = s.history[0]; const installed = useInstalled();
  return (
    <div className="wrap hm" data-testid="home">
      <div className="hm-hero">
        <div className="hm-eyebrow"><LuShieldCheck size={14} /> SENTINEL AI</div>
        <h2>Got a suspicious message?</h2>
        <p>Paste it or upload a screenshot. We tell you in seconds if it looks like a scam.</p>
        <button type="button" className="hm-main" onClick={() => actions.go('analyze')} data-testid="home-analyze"><LuRadar size={20} /> Check a message</button>
        <button type="button" onClick={() => { void pasteAndCheck(); }} data-testid="home-paste-check" style={{ marginTop: 10, width: '100%', minHeight: 48, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8, borderRadius: 14, border: '1px solid rgba(255,255,255,.35)', background: 'transparent', color: 'inherit', fontSize: 15, fontWeight: 600 }}><LuClipboardPaste size={18} /> Paste copied message and check</button>
      </div>

      <div className="hm-sos" data-testid="home-sos">
        <div className="hm-sos-t"><LuSiren size={20} /><div><b>Already paid or shared an OTP?</b><span>Act fast. Quick steps can still save your money.</span></div></div>
        <div className="hm-sos-row">
          <div className="hm-sos-b" {...press(() => actions.go('emergency'))} data-testid="home-help">Get help now</div>
          <div className="hm-sos-b alt" {...press(() => { window.location.href = 'tel:1930'; })} data-testid="home-call"><LuPhoneCall size={16} /> Call 1930</div>
        </div>
      </div>

      {!installed && (
        <div className="hm-get" data-testid="home-install" {...press(() => { void installApp(); })}>
          <span className="hm-ic"><LuDownload size={22} /></span><div><b>Install SENTINEL on your phone</b><span>Opens like a normal app, works even with weak internet.</span></div><LuChevronRight size={20} />
        </div>
      )}
      {!inGuardApp && (
        <div className="hm-get guard" data-testid="home-guard" {...press(() => { window.location.href = GUARD_APK_PAGE; })}>
          <span className="hm-ic"><LuSmartphone size={22} /></span><div><b>Android Auto-Guard</b><span>Warns you about scam SMS and WhatsApp messages automatically. Download the app.</span></div><LuChevronRight size={20} />
        </div>
      )}

      {last && (
        <div className="hm-last" {...press(() => actions.open(last.id, 'analyze'))} data-testid="home-last">
          <div><small>Your last check</small><b>{last.score.severity} risk · {last.score.total}/100</b><span>{catLabel(last.category.primary.id)}</span></div><LuChevronRight size={20} />
        </div>
      )}

      <div className="hm-h">All features</div>
      <div className="hm-grid">
        {TILES.map(t => (
          <div key={t.id} className={`hm-tile t-${t.tone}`} {...press(() => actions.go(t.id))} aria-label={t.title} data-testid={`home-tile-${t.id}`}>
            <span className="hm-ic">{t.icon}</span><b>{t.title}</b><span>{t.hint}</span>
          </div>
        ))}
      </div>
      <p className="hm-foot">Checks run in your browser. Nothing is uploaded unless you choose the AI or screenshot options.</p>
    </div>
  );
}
