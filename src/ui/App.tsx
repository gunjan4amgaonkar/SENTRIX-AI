import { useEffect, useRef, useState } from 'react';
import { LuLayoutDashboard, LuRadar, LuNetwork, LuDatabase, LuHistory, LuFileText, LuSettings, LuShield } from 'react-icons/lu';
import { getDb, actions, useStore, syncRouteFromHash } from './store';
import type { Route } from './store';
import { Dashboard } from './Dashboard';
import { Analyze } from './Analyze';
import { Network } from './Network';
import { Incidents } from './Incidents';
import { History } from './History';
import { Reports } from './Reports';
import { Settings } from './Settings';

const NAV: { id: Route; label: string; icon: React.ReactNode }[] = [
  { id: 'dashboard', label: 'Dashboard', icon: <LuLayoutDashboard size={17} /> }, { id: 'analyze', label: 'Analyze Evidence', icon: <LuRadar size={17} /> },
  { id: 'network', label: 'Scam DNA Network', icon: <LuNetwork size={17} /> }, { id: 'incidents', label: 'Incident Intelligence', icon: <LuDatabase size={17} /> },
  { id: 'history', label: 'Evidence History', icon: <LuHistory size={17} /> }, { id: 'reports', label: 'Reports', icon: <LuFileText size={17} /> }, { id: 'settings', label: 'Settings', icon: <LuSettings size={17} /> },
];
const TITLES: Record<Route, string> = { dashboard: 'Dashboard', analyze: 'Analyze Evidence', network: 'Scam DNA Network', incidents: 'Incident Intelligence', history: 'Evidence History', reports: 'Reports', settings: 'Settings' };
const DESKTOP_MQ = '(min-width: 861px)';

export function App() {
  const s = useStore();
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

  useEffect(() => { setPeeked(null); }, [s.route]);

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
        <div className="brand"><div className="brand-mark"><LuShield size={19} /></div><div><b>SENTINEL</b><small>SCAM EVIDENCE INTELLIGENCE</small></div></div>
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
          <span className={`pill ${s.health?.ok ? 'info' : 'neutral'}`}>BACKEND · {s.health?.ok ? 'ONLINE' : 'OFFLINE'}</span></header>
        <main className="scroll" id="main">
          {s.route === 'dashboard' && <Dashboard />}{s.route === 'analyze' && <Analyze />}{s.route === 'network' && <Network />}{s.route === 'incidents' && <Incidents />}
          {s.route === 'history' && <History />}{s.route === 'reports' && <Reports />}{s.route === 'settings' && <Settings />}
        </main>
      </div>
      {s.toast && <div className="toast" role="status">{s.toast}</div>}
    </div>
  );
}
