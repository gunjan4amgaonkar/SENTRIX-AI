import { useEffect, useState } from 'react';
import { LuLayoutDashboard, LuRadar, LuNetwork, LuDatabase, LuHistory, LuFileText, LuSettings, LuShield, LuMenu, LuX } from 'react-icons/lu';
import { getDb, actions, useStore, syncRouteFromHash } from './store';
import type { Route } from './store';
import { Dashboard } from './Dashboard';
import { Analyze } from './Analyze';
import { Network } from './Network';
import { Incidents } from './Incidents';
import { History } from './History';
import { Reports } from './Reports';
import { Settings } from './Settings';

const NAV: { id: Route; label: string; short: string; icon: React.ReactNode }[] = [
  { id: 'dashboard', label: 'Dashboard', short: 'Home', icon: <LuLayoutDashboard size={17} /> },
  { id: 'analyze', label: 'Analyze Evidence', short: 'Analyze', icon: <LuRadar size={17} /> },
  { id: 'network', label: 'Scam DNA Network', short: 'Network', icon: <LuNetwork size={17} /> },
  { id: 'incidents', label: 'Incident Intelligence', short: 'Cases', icon: <LuDatabase size={17} /> },
  { id: 'history', label: 'Evidence History', short: 'History', icon: <LuHistory size={17} /> },
  { id: 'reports', label: 'Reports', short: 'Reports', icon: <LuFileText size={17} /> },
  { id: 'settings', label: 'Settings', short: 'Settings', icon: <LuSettings size={17} /> },
];
const MOBILE_TABS: Route[] = ['analyze', 'dashboard', 'network', 'incidents', 'history'];
const TITLES: Record<Route, string> = { dashboard: 'Dashboard', analyze: 'Analyze Evidence', network: 'Scam DNA Network', incidents: 'Incident Intelligence', history: 'Evidence History', reports: 'Reports', settings: 'Settings' };

export function App() {
  const s = useStore();
  const [menuOpen, setMenuOpen] = useState(false);
  useEffect(() => { syncRouteFromHash(); window.addEventListener('hashchange', syncRouteFromHash); actions.checkBackend(); return () => window.removeEventListener('hashchange', syncRouteFromHash); }, []);
  const badge = (id: Route) => id === 'history' ? s.history.length || '' : id === 'incidents' ? getDb().length : '';
  const go = (id: Route) => { actions.go(id); setMenuOpen(false); };
  return (
    <div className="app">
      {menuOpen && <div className="scrim side-scrim" onClick={() => setMenuOpen(false)} aria-hidden="true" />}
      <aside className={`side${menuOpen ? ' open' : ''}`} aria-label="Primary">
        <div className="brand">
          <div className="brand-mark"><LuShield size={19} /></div>
          <div><b>SENTINEL</b><small>SCAM EVIDENCE INTELLIGENCE</small></div>
          <button className="btn sm ghost side-close" onClick={() => setMenuOpen(false)} aria-label="Close navigation"><LuX size={18} /></button>
        </div>
        <nav className="nav">{NAV.map(n => <button key={n.id} className={s.route === n.id ? 'on' : ''} onClick={() => go(n.id)} aria-current={s.route === n.id ? 'page' : undefined} data-testid={`nav-${n.id}`}>{n.icon}{n.label}<span className="badge">{badge(n.id)}</span></button>)}</nav>
        <div className="side-foot"><div className="row"><span style={{ width: 8, height: 8, borderRadius: 8, background: '#34d399', boxShadow: '0 0 8px #34d399' }} /><b style={{ fontSize: 12.5 }}>Local-only analysis</b></div><div style={{ marginTop: 4 }}>Evidence never leaves this browser. Case data is synthetic demo intelligence.</div></div>
      </aside>
      <div className="main">
        <header className="top">
          <button className="btn sm ghost menu-btn" onClick={() => setMenuOpen(true)} aria-label="Open navigation" aria-expanded={menuOpen}><LuMenu size={20} /></button>
          <h1>{TITLES[s.route]}</h1>
          <span className="sub">PS 02 · Suspicious Evidence &amp; Scam Threat Analyzer</span>
          <span className="sp" />
          <span className="pill info engine-pill" title="Level 1 engine runs in your browser">ENGINE · IN-BROWSER</span>
          <span className={`pill ${s.health?.ok ? 'info' : 'neutral'} backend-pill`}>BACKEND · {s.health?.ok ? 'ONLINE' : 'OFFLINE'}</span>
        </header>
        <main className="scroll" id="main">
          {s.route === 'dashboard' && <Dashboard />}{s.route === 'analyze' && <Analyze />}{s.route === 'network' && <Network />}{s.route === 'incidents' && <Incidents />}
          {s.route === 'history' && <History />}{s.route === 'reports' && <Reports />}{s.route === 'settings' && <Settings />}
        </main>
        <nav className="mobile-nav" aria-label="Mobile quick navigation">
          {MOBILE_TABS.map(id => {
            const n = NAV.find(x => x.id === id)!;
            const b = badge(id);
            return (
              <button key={id} className={s.route === id ? 'on' : ''} onClick={() => go(id)} aria-current={s.route === id ? 'page' : undefined}>
                <span className="m-ic">{n.icon}{b !== '' && <span className="m-badge">{b}</span>}</span>
                <span>{n.short}</span>
              </button>
            );
          })}
        </nav>
      </div>
      {s.toast && <div className="toast" role="status">{s.toast}</div>}
    </div>
  );
}
