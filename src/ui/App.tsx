import { useEffect, useRef, useState } from 'react';
import { LuLayoutDashboard, LuRadar, LuNetwork, LuDatabase, LuHistory, LuFileText, LuSettings, LuShield, LuSiren, LuHouse, LuDownload, LuSun, LuMoon } from 'react-icons/lu';
import { getDb, actions, useStore, syncRouteFromHash } from './store';
import type { Route } from './store';
import { Dashboard } from './Dashboard';
import { Home } from './Home';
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
  { id: 'history', label: 'Evidence History', icon: <LuHistory size={17} /> }, { id: 'reports', label: 'Reports', icon: <LuFileText size={17} /> }, { id: 'emergency', label: 'I Already Paid', icon: <LuSiren size={17} /> }, { id: 'settings', label: 'Settings', icon: <LuSettings size={17} /> },
];
const TITLES: Record<Route, string> = { home: 'SENTINEL', dashboard: 'Dashboard', analyze: 'Analyze Evidence', network: 'Scam DNA Network', incidents: 'Incident Intelligence', history: 'Evidence History', reports: 'Reports', emergency: 'I Already Paid', settings: 'Settings' };
// Mobile only: five always-visible tabs (no hidden menu). Dashboard, Incidents, Reports and Settings are tiles on the Home screen.
const MOBILE_TABS: { id: Route; label: string; icon: React.ReactNode }[] = [
  { id: 'home', label: 'Home', icon: <LuHouse size={19} /> }, { id: 'analyze', label: 'Check', icon: <LuRadar size={19} /> }, { id: 'emergency', label: 'I paid', icon: <LuSiren size={19} /> },
  { id: 'history', label: 'History', icon: <LuHistory size={19} /> }, { id: 'network', label: 'Network', icon: <LuNetwork size={19} /> },
];
const DESKTOP_MQ = '(min-width: 861px)';

export function App() {
  const s = useStore(); const isInstalled = useInstalled(); const theme = useTheme();
  const [peeked, setPeeked] = useState<Route | null>(null);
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

  useEffect(() => { setPeeked(null); document.getElementById('main')?.scrollTo({ top: 0 }); }, [s.route]);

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

  const onNavClick = (id: Route) => {
    if (!window.matchMedia(DESKTOP_MQ).matches) {
      setPeeked(null);
      actions.go(id);
      return;
    }
    if (peeked !== id) {
      setPeeked(id);
      return;
    }
    setPeeked(null);
    actions.go(id);
  };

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
        <header className="top"><h1>{TITLES[s.route]}</h1><span className="sub">PS 02 · Suspicious Evidence &amp; Scam Threat Analyzer</span><span className="sp" />
          <span className="pill info eng" title="Level 1 engine runs in your browser">ENGINE · IN-BROWSER</span>
          <span className={`pill ${s.health?.ok ? 'info' : 'neutral'}`}><span className="pt-l">BACKEND · </span>{s.health?.ok ? 'ONLINE' : 'OFFLINE'}</span>
          {!isInstalled && <button type="button" className="hbtn" data-testid="install-btn" onClick={() => { void installApp(); }} title="Install SENTINEL AI as an app"><LuDownload size={15} /><span className="hbtn-t">Install</span></button>}
          <button type="button" className="hbtn ghost" data-testid="theme-toggle" onClick={toggleTheme} aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'} title={theme === 'dark' ? 'Light theme' : 'Dark theme'}>{theme === 'dark' ? <LuSun size={16} /> : <LuMoon size={16} />}</button></header>
        <main className="scroll" id="main">
          {s.route === 'home' && <Home />}{s.route === 'dashboard' && <Dashboard />}{s.route === 'analyze' && <Analyze />}{s.route === 'network' && <Network />}{s.route === 'incidents' && <Incidents />}
          {s.route === 'history' && <History />}{s.route === 'reports' && <Reports />}{s.route === 'emergency' && <Emergency />}{s.route === 'settings' && <Settings />}
        </main>
      </div>
      <nav className="mbar" aria-label="Primary mobile">
        {MOBILE_TABS.map(n => {
          const active = s.route === n.id;
          const b = badge(n.id);
          return (
            <button key={n.id} type="button" className={[active ? 'on' : '', n.id === 'emergency' ? 'sos' : ''].filter(Boolean).join(' ') || undefined} onClick={() => { if (active) document.getElementById('main')?.scrollTo({ top: 0, behavior: 'smooth' }); else actions.go(n.id); }} aria-current={active ? 'page' : undefined} aria-label={n.label} data-testid={`mnav-${n.id}`}>
              <span className="mi" aria-hidden="true">{n.icon}{b ? <span className="mb-badge">{b}</span> : null}</span>
              <span className="ml">{n.label}</span>
            </button>
          );
        })}
      </nav>
      {s.toast && <div className="toast" role="status">{s.toast}</div>}
    </div>
  );
}
