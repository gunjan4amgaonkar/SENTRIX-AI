import { useEffect, useRef, useState } from 'react';
import { LuLayoutDashboard, LuRadar, LuNetwork, LuDatabase, LuHistory, LuFileText, LuSettings, LuShield, LuMenu, LuSiren, LuDownload, LuSun, LuMoon } from 'react-icons/lu';
import { getDb, actions, useStore, syncRouteFromHash } from './store';
import type { Route } from './store';
import { Dashboard } from './Dashboard';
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
const TITLES: Record<Route, string> = { dashboard: 'Dashboard', analyze: 'Analyze Evidence', network: 'Scam DNA Network', incidents: 'Incident Intelligence', history: 'Evidence History', reports: 'Reports', emergency: 'I Already Paid', settings: 'Settings' };
// Mobile only: most-used sections live in the bottom bar, everything else in the hamburger (☰) menu.
const BOTTOM_IDS: Route[] = ['dashboard', 'analyze', 'history', 'network'];
const SHORT: Partial<Record<Route, string>> = { dashboard: 'Dashboard', analyze: 'Analyze', history: 'History', network: 'Network' };
const DESKTOP_MQ = '(min-width: 861px)';

export function App() {
  const s = useStore(); const isInstalled = useInstalled(); const theme = useTheme();
  const [peeked, setPeeked] = useState<Route | null>(null);
  const [desktopNav, setDesktopNav] = useState(() => typeof window !== 'undefined' && window.matchMedia(DESKTOP_MQ).matches);
  const [menuOpen, setMenuOpen] = useState(false);
  const sideRef = useRef<HTMLElement>(null);

  useEffect(() => {
    syncRouteFromHash();
    window.addEventListener('hashchange', syncRouteFromHash);
    actions.checkBackend();
    const mq = window.matchMedia(DESKTOP_MQ);
    const onMq = () => {
      setDesktopNav(mq.matches);
      if (!mq.matches) setPeeked(null);
      if (mq.matches) setMenuOpen(false);
    };
    setDesktopNav(mq.matches);
    mq.addEventListener('change', onMq);
    return () => {
      window.removeEventListener('hashchange', syncRouteFromHash);
      mq.removeEventListener('change', onMq);
    };
  }, []);

  useEffect(() => { setPeeked(null); setMenuOpen(false); }, [s.route]);

  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setMenuOpen(false); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [menuOpen]);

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

  const bottomNav = NAV.filter(n => BOTTOM_IDS.includes(n.id)).sort((a, b) => BOTTOM_IDS.indexOf(a.id) - BOTTOM_IDS.indexOf(b.id));
  const menuNav = NAV.filter(n => !BOTTOM_IDS.includes(n.id));
  const menuActive = menuNav.some(n => n.id === s.route);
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
          <span className="pill info" title="Level 1 engine runs in your browser">ENGINE · IN-BROWSER</span>
          <span className={`pill ${s.health?.ok ? 'info' : 'neutral'}`}>BACKEND · {s.health?.ok ? 'ONLINE' : 'OFFLINE'}</span>
          {!isInstalled && <button type="button" className="hbtn" data-testid="install-btn" onClick={() => { void installApp(); }} title="Install SENTINEL AI as an app"><LuDownload size={15} /><span className="hbtn-t">Install app</span></button>}
          <button type="button" className="hbtn ghost" data-testid="theme-toggle" onClick={toggleTheme} aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'} title={theme === 'dark' ? 'Light theme' : 'Dark theme'}>{theme === 'dark' ? <LuSun size={16} /> : <LuMoon size={16} />}</button></header>
        <main className="scroll" id="main">
          {s.route === 'dashboard' && <Dashboard />}{s.route === 'analyze' && <Analyze />}{s.route === 'network' && <Network />}{s.route === 'incidents' && <Incidents />}
          {s.route === 'history' && <History />}{s.route === 'reports' && <Reports />}{s.route === 'emergency' && <Emergency />}{s.route === 'settings' && <Settings />}
        </main>
      </div>
      <nav className="mbar" aria-label="Primary mobile">
        {bottomNav.map(n => {
          const active = s.route === n.id;
          const b = badge(n.id);
          return (
            <button key={n.id} type="button" className={active ? 'on' : undefined} onClick={() => actions.go(n.id)} aria-current={active ? 'page' : undefined} data-testid={`mnav-${n.id}`}>
              <span className="mi" aria-hidden="true">{n.icon}{b ? <span className="mb-badge">{b}</span> : null}</span>
              <span className="ml">{SHORT[n.id] ?? n.label}</span>
            </button>
          );
        })}
        <button type="button" className={menuActive || menuOpen ? 'on' : undefined} onClick={() => setMenuOpen(o => !o)} aria-expanded={menuOpen} aria-haspopup="dialog" aria-label="Open menu" data-testid="mnav-menu">
          <span className="mi" aria-hidden="true"><LuMenu size={17} /></span>
          <span className="ml">Menu</span>
        </button>
      </nav>
      {menuOpen && <div className="mback" onClick={() => setMenuOpen(false)} />}
      {menuOpen && (
        <div className="msheet" role="dialog" aria-label="More navigation">
          {menuNav.map(n => {
            const active = s.route === n.id;
            const b = badge(n.id);
            return (
              <button key={n.id} type="button" className={active ? 'on' : undefined} onClick={() => { setMenuOpen(false); actions.go(n.id); }} aria-current={active ? 'page' : undefined} data-testid={`mmenu-${n.id}`}>
                <span className="mi" aria-hidden="true">{n.icon}</span>
                <span className="ml">{n.label}</span>
                {b ? <span className="mb-count">{b}</span> : null}
              </button>
            );
          })}
        </div>
      )}
      {s.toast && <div className="toast" role="status">{s.toast}</div>}
    </div>
  );
}
