import { useEffect, useRef, useState } from 'react';
import { LuLayoutDashboard, LuRadar, LuNetwork, LuDatabase, LuHistory, LuFileText, LuSettings, LuShield, LuSiren, LuHouse, LuDownload, LuSun, LuMoon, LuMenu, LuX, LuMessageCircleQuestion } from 'react-icons/lu';
import { getDb, actions, useStore, syncRouteFromHash } from './store';
import type { Route } from './store';
import { Dashboard } from './Dashboard';
import { Ask } from './Ask';
import { Analyze } from './Analyze';
import { Network } from './Network';
import { Incidents } from './Incidents';
import { History } from './History';
import { Reports } from './Reports';
import { Settings } from './Settings';
import { Emergency } from './Emergency';
import { installApp, useInstalled } from '../installbtn';
import { toggleTheme, useTheme } from '../theme';

const NAV: { id: Route; label: string; icon: React.ReactNode }[] = [
  { id: 'dashboard', label: 'Dashboard', icon: <LuLayoutDashboard size={17} /> }, { id: 'analyze', label: 'Analyze Evidence', icon: <LuRadar size={17} /> },
  { id: 'network', label: 'Scam DNA Network', icon: <LuNetwork size={17} /> }, { id: 'incidents', label: 'Incident Intelligence', icon: <LuDatabase size={17} /> },
  { id: 'history', label: 'Evidence History', icon: <LuHistory size={17} /> }, { id: 'reports', label: 'Reports', icon: <LuFileText size={17} /> }, { id: 'ask', label: 'Ask SENTINEL', icon: <LuMessageCircleQuestion size={17} /> }, { id: 'emergency', label: 'I Already Paid', icon: <LuSiren size={17} /> }, { id: 'settings', label: 'Settings', icon: <LuSettings size={17} /> },
];
const TITLES: Record<Route, string> = { home: 'Dashboard', dashboard: 'Dashboard', analyze: 'Analyze Evidence', network: 'Scam DNA Network', incidents: 'Incident Intelligence', history: 'Evidence History', reports: 'Reports', ask: 'Ask SENTINEL', emergency: 'I Already Paid', settings: 'Settings' };
// Mobile only: there is no bottom bar. EVERY feature (with its real name) is in the left menu behind the hamburger button.
const DESKTOP_MQ = '(min-width: 861px)';
const DRAWER_NAV: { id: Route; label: string; icon: React.ReactNode }[] = [{ id: 'home', label: 'Dashboard', icon: <LuLayoutDashboard size={18} /> }, ...NAV.filter(n => n.id !== 'dashboard').map(n => ({ ...n, icon: n.icon }))];

export function App() {
  const s = useStore(); const isInstalled = useInstalled(); const theme = useTheme();
  const [peeked, setPeeked] = useState<Route | null>(null);
  const [drawer, setDrawer] = useState(false);
  const [desktopNav, setDesktopNav] = useState(() => typeof window !== 'undefined' && window.matchMedia(DESKTOP_MQ).matches);
  const sideRef = useRef<HTMLElement>(null);

  useEffect(() => {
    syncRouteFromHash();
    window.addEventListener('hashchange', syncRouteFromHash);
    actions.checkBackend();
    const mq = window.matchMedia(DESKTOP_MQ);
    const onMq = () => {
      setDesktopNav(mq.matches);
      if (!mq.matches) setPeeked(null);
    };
    setDesktopNav(mq.matches);
    mq.addEventListener('change', onMq);
    return () => {
      window.removeEventListener('hashchange', syncRouteFromHash);
      mq.removeEventListener('change', onMq);
    };
  }, []);

  useEffect(() => { setPeeked(null); setDrawer(false); document.getElementById('main')?.scrollTo({ top: 0 }); }, [s.route]);
  useEffect(() => {
    if (!drawer) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setDrawer(false); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [drawer]);

  useEffect(() => {
    if (!peeked) return;
    const onDown = (e: PointerEvent) => {
      if (sideRef.current && !sideRef.current.contains(e.target as Node)) setPeeked(null);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setPeeked(null);
    };
    document.addEventListener('pointerdown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('pointerdown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [peeked]);

  // Laptops show every feature name next to its icon, so one click goes straight to the page.
  const onNavClick = (id: Route) => { setPeeked(null); actions.go(id); };

  const badge = (id: Route) => id === 'history' ? s.history.length || '' : id === 'incidents' ? getDb().length : '';
  return (
    <div className="app">
      <aside ref={sideRef} className={`side${desktopNav && peeked ? ' expanded' : ''}`} aria-label="Primary">
        <div className="brand"><div className="brand-mark"><img src="icon-192.png" alt="SENTINEL AI logo" width="40" height="40" /></div><div><b>SENTINEL</b><small>SCAM EVIDENCE INTELLIGENCE</small></div></div>
        <nav className="nav">{NAV.map(n => {
          const active = s.route === n.id;
          const isPeek = desktopNav && peeked === n.id;
          const cls = [active ? 'on' : '', isPeek ? 'peek' : ''].filter(Boolean).join(' ') || undefined;
          return (
            <button key={n.id} type="button" className={cls} onClick={() => onNavClick(n.id)} aria-current={active ? 'page' : undefined} aria-label={n.label} aria-expanded={desktopNav ? isPeek : undefined} data-testid={`nav-${n.id}`}>
              <span className="nav-ic" aria-hidden="true">{n.icon}</span>
              <span className="nav-label">{n.label}</span>
              <span className="badge">{badge(n.id)}</span>
            </button>
          );
        })}</nav>
        <div className="side-foot"><div className="row"><span style={{ width: 8, height: 8, borderRadius: 8, background: '#34d399', boxShadow: '0 0 8px #34d399' }} /><b style={{ fontSize: 12.5 }}>Local-only analysis</b></div><div style={{ marginTop: 4 }}>Evidence never leaves this browser. Case data is synthetic demo intelligence.</div></div>
      </aside>
      <div className="main">
        <header className="top"><button type="button" className="hbtn ghost mburger" data-testid="menu-btn" onClick={() => setDrawer(true)} aria-label="Open the menu with all features" aria-expanded={drawer}><LuMenu size={19} /></button><h1>{TITLES[s.route]}</h1><span className="sub">PS 02 · Suspicious Evidence &amp; Scam Threat Analyzer</span><span className="sp" />
          <span className="pill info eng" title="Level 1 engine runs in your browser">ENGINE · IN-BROWSER</span>
          <span className={`pill ${s.health?.ok ? 'info' : 'neutral'}`}><span className="pt-l">BACKEND · </span>{s.health?.ok ? 'ONLINE' : 'OFFLINE'}</span>
          {!isInstalled && <button type="button" className="hbtn" data-testid="install-btn" onClick={() => { void installApp(); }} title="Install SENTINEL AI as an app"><LuDownload size={15} /><span className="hbtn-t">Install</span></button>}
          <button type="button" className="hbtn ghost" data-testid="theme-toggle" onClick={toggleTheme} aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'} title={theme === 'dark' ? 'Light theme' : 'Dark theme'}>{theme === 'dark' ? <LuSun size={16} /> : <LuMoon size={16} />}</button></header>
        <main className="scroll" id="main">
          {/* Phones: Home shows the live dashboard (counts and bars); the Dashboard menu item opens the feature cards. Laptops are unchanged. */}{s.route === 'home' && <Dashboard />}{s.route === 'dashboard' && <Dashboard />}{s.route === 'analyze' && <Analyze />}{s.route === 'ask' && <Ask />}{s.route === 'network' && <Network />}{s.route === 'incidents' && <Incidents />}
          {s.route === 'history' && <History />}{s.route === 'reports' && <Reports />}{s.route === 'emergency' && <Emergency />}{s.route === 'settings' && <Settings />}
        </main>
      </div>
      <div className={`mdrawer${drawer ? ' open' : ''}`} aria-hidden={!drawer} data-testid="drawer">
        <div className="mdrawer-bg" onClick={() => setDrawer(false)} />
        <nav className="mdrawer-sheet" aria-label="All features">
          <div className="md-brand"><img src="icon-192.png" alt="" width="38" height="38" /><div><b>SENTINEL</b><small>SCAM EVIDENCE INTELLIGENCE</small></div>
            <div role="button" tabIndex={drawer ? 0 : -1} className="md-close" aria-label="Close the menu" data-testid="drawer-close" onClick={() => setDrawer(false)} onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setDrawer(false); } }}><LuX size={18} /></div></div>
          {DRAWER_NAV.map(n => {
            const active = s.route === n.id; const b = badge(n.id);
            const go = () => { if (active) setDrawer(false); else actions.go(n.id); };
            return (
              <div key={n.id} role="button" tabIndex={drawer ? 0 : -1} className={['md-item', active ? 'on' : '', n.id === 'emergency' ? 'sos' : ''].filter(Boolean).join(' ')} onClick={go} onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } }} aria-current={active ? 'page' : undefined} data-testid={`drawer-${n.id}`}>
                <span className="md-ic" aria-hidden="true">{n.icon}</span><span className="md-t">{n.label}</span>{b ? <span className="md-n">{b}</span> : null}
              </div>
            );
          })}
          <div className="md-foot">Local-only analysis. Evidence never leaves this browser unless you choose the AI or screenshot options.</div>
        </nav>
      </div>
      {s.toast && <div className="toast" role="status">{s.toast}</div>}
    </div>
  );
}
