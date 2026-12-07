import { useEffect, useRef, useState } from 'react';
import type { CSSProperties, ReactNode } from 'react';
import { LuPhone, LuMail, LuLandmark, LuCreditCard, LuHash, LuGlobe, LuLink, LuServer, LuBuilding2, LuWaypoints, LuFileText, LuShieldAlert } from 'react-icons/lu';
import type { Dna, EntityType, Severity } from '../engine';
import { KB } from '../engine';

export const SEV_COLOR: Record<Severity, string> = { HIGH: '#e5606e', MEDIUM: '#f2b33d', LOW: '#34d399' };
export const TYPE_COLOR: Record<EntityType | 'incident' | 'evidence', string> = {
  phone: '#4c8dff', email: '#6aa8ff', upi: '#34d399', bank_account: '#2fbf9b', ifsc: '#5fd6b5', domain: '#e5606e', url: '#f0828d', short_url: '#f2a05a', ip: '#ff7a59', org: '#9b8cff', incident: '#22d3ee', evidence: '#ffffff',
};
export const CLASS_LABEL: Record<string, string> = { contact: 'Contact handles', financial: 'Financial handles', web: 'Web targets', impersonated: 'Impersonated entities' };
export const TYPE_NAME: Record<EntityType, string> = { phone: 'Phone', email: 'Email', upi: 'UPI ID', bank_account: 'Bank A/c', ifsc: 'IFSC', domain: 'Domain', url: 'URL', short_url: 'Short URL', ip: 'IP', org: 'Org' };
export const catLabel = (id: string) => KB.categories[id]?.label ?? id;
export const catShort = (id: string) => KB.categories[id]?.short ?? id;

export function TypeIcon({ type, size = 15 }: { type: EntityType | 'incident' | 'evidence'; size?: number }) {
  const P = { size, color: TYPE_COLOR[type] } as const;
  switch (type) {
    case 'phone': return <LuPhone {...P} />; case 'email': return <LuMail {...P} />; case 'upi': return <LuCreditCard {...P} />; case 'bank_account': return <LuLandmark {...P} />;
    case 'ifsc': return <LuHash {...P} />; case 'domain': return <LuGlobe {...P} />; case 'url': return <LuLink {...P} />; case 'short_url': return <LuWaypoints {...P} />;
    case 'ip': return <LuServer {...P} />; case 'org': return <LuBuilding2 {...P} />; case 'incident': return <LuFileText {...P} />; default: return <LuShieldAlert {...P} />;
  }
}
export const Sev = ({ s }: { s: Severity }) => <span className={`pill ${s}`}>{s}</span>;
export const Synthetic = () => <span className="pill demo" title="Synthetic demo record — not real-world intelligence">SYNTHETIC DEMO</span>;
export function Card({ title, icon, right, children, flat, pad = true, id, cls, delay }: { title?: ReactNode; icon?: ReactNode; right?: ReactNode; children: ReactNode; flat?: boolean; pad?: boolean; id?: string; cls?: string; delay?: number }) {
  return <section id={id} className={`card${flat ? ' flat' : ''}${cls ? ' ' + cls : ''}`} style={delay !== undefined ? ({ '--d': `${delay}ms` } as CSSProperties) : undefined}>{title && <div className="card-h">{icon && <span className="ic">{icon}</span>}<h3>{title}</h3><span className="sp" />{right}</div>}{pad ? <div className="card-b">{children}</div> : children}</section>;
}

/** Semi-circular threat gauge with the 30/60 severity thresholds marked. */
export function Gauge({ score, severity }: { score: number; severity: Severity }) {
  const R = 100, C = Math.PI * R; const pt = (v: number) => { const a = Math.PI * (1 - v / 100); return [125 + R * Math.cos(a), 118 - R * Math.sin(a)]; };
  const seg = (a: number, b: number, col: string) => { const [x1, y1] = pt(a), [x2, y2] = pt(b); return <path d={`M${x1} ${y1} A${R} ${R} 0 0 1 ${x2} ${y2}`} stroke={col} strokeWidth="10" fill="none" opacity=".18" />; };
  const col = SEV_COLOR[severity]; const [tx, ty] = pt(score);
  return (
    <div className="gauge" role="img" aria-label={`Risk score ${score} out of 100, ${severity}`}>
      <svg viewBox="0 0 250 135">
        {seg(0, 30, '#34d399')}{seg(30, 60, '#f2b33d')}{seg(60, 100, '#e5606e')}
        <path d={`M25 118 A${R} ${R} 0 0 1 225 118`} stroke={col} strokeWidth="10" fill="none" strokeLinecap="round" strokeDasharray={`${(C * score) / 100} ${C}`} style={{ transition: 'stroke-dasharray .9s cubic-bezier(.2,.8,.2,1)', filter: `drop-shadow(0 0 8px ${col}88)` }} />
        <circle cx={tx} cy={ty} r="5.5" fill="#050a16" stroke={col} strokeWidth="2.5" />
        {[30, 60].map(t => { const [x, y] = pt(t); const [x2, y2] = [125 + (R + 12) * Math.cos(Math.PI * (1 - t / 100)), 118 - (R + 12) * Math.sin(Math.PI * (1 - t / 100))]; return <g key={t}><line x1={x} y1={y} x2={x2} y2={y2} stroke="#5d6b8f" /><text x={x2} y={y2 - 3} fill="#5d6b8f" fontSize="9" textAnchor="middle">{t}</text></g>; })}
      </svg>
      <div className="num"><b style={{ color: col }}>{score}</b><span>RISK SCORE / 100</span></div>
    </div>
  );
}

const GENE_COLOR = ['#22d3ee', '#f2b33d', '#34d399', '#4c8dff', '#9b8cff'];
/** The "Scam DNA" double helix: five genes (Lure · Pressure · Payment · Delivery · Impersonation). */
export function DnaStrand({ dna, compact }: { dna: Dna; compact?: boolean }) {
  const W = 640, H = compact ? 96 : 132, cy = compact ? 34 : 52, A = compact ? 22 : 34, per = 58;
  const pts = (ph: number) => Array.from({ length: Math.floor(W / 4) + 1 }, (_, i) => `${i === 0 ? 'M' : 'L'}${i * 4} ${cy + A * Math.sin((i * 4) / per * Math.PI + ph)}`).join(' ');
  const xs = dna.genes.map((_, i) => 70 + i * ((W - 140) / 4));
  return (
    <div className="dna-wrap" aria-label={`Scam DNA ${dna.code}`}>
      <svg viewBox={`0 0 ${W} ${H}`}>
        {Array.from({ length: Math.floor(W / 14) }, (_, i) => { const x = 8 + i * 14; const s = Math.sin(x / per * Math.PI); return <line key={i} x1={x} x2={x} y1={cy + A * s} y2={cy - A * s} stroke="#4c8dff" strokeOpacity=".22" />; })}
        <path d={pts(0)} fill="none" stroke="#22d3ee" strokeOpacity=".55" strokeWidth="2" /><path d={pts(Math.PI)} fill="none" stroke="#4c8dff" strokeOpacity=".55" strokeWidth="2" />
        {dna.genes.map((g, i) => (
          <g key={g.gene}>
            <line x1={xs[i]} x2={xs[i]} y1={cy - A - 4} y2={cy + A + 4} stroke={GENE_COLOR[i]} strokeWidth="3" strokeLinecap="round" />
            <circle cx={xs[i]} cy={cy - A - 4} r="5" fill="#060a14" stroke={GENE_COLOR[i]} strokeWidth="2" /><circle cx={xs[i]} cy={cy + A + 4} r="5" fill="#060a14" stroke={GENE_COLOR[i]} strokeWidth="2" />
            <text x={xs[i]} y={cy + A + 22} textAnchor="middle" fill={GENE_COLOR[i]} fontSize="9.5" fontWeight="700" letterSpacing=".08em">{g.gene.toUpperCase()}</text>
            <text x={xs[i]} y={cy + A + 35} textAnchor="middle" fill={g.value === 'NONE' ? '#5d6b8f' : '#dfe7ff'} fontSize="10.5" fontFamily="var(--mono)">{g.value}</text>
          </g>
        ))}
      </svg>
    </div>
  );
}

export function Bar({ value, max = 100, tone }: { value: number; max?: number; tone?: 'red' | 'amber' | 'green' }) {
  return <div className="bar"><i className={tone} style={{ width: `${Math.max(2, Math.min(100, (value / max) * 100))}%` }} /></div>;
}
export const fmtDate = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
export const confTone = (c: number) => (c >= 0.8 ? 'red' : c >= 0.5 ? 'amber' : undefined);

/** Counts up from the previously shown value to `value` (eased). Honors prefers-reduced-motion. */
export function CountUp({ value, ms = 1100, delay = 0 }: { value: number; ms?: number; delay?: number }) {
  const [n, setN] = useState(0); const from = useRef(0);
  useEffect(() => {
    if (typeof window === 'undefined' || window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) { setN(value); from.current = value; return; }
    let raf = 0; const a = from.current; let t0 = 0; const start = performance.now() + delay;
    const tick = (t: number) => {
      if (t < start) { raf = requestAnimationFrame(tick); return; }
      if (!t0) t0 = t; const k = Math.min(1, (t - t0) / ms); const e = 1 - Math.pow(1 - k, 3);
      setN(Math.round(a + (value - a) * e)); if (k < 1) raf = requestAnimationFrame(tick); else from.current = value;
    };
    raf = requestAnimationFrame(tick); return () => cancelAnimationFrame(raf);
  }, [value]);
  return <span data-value={value}>{n}</span>;
}
