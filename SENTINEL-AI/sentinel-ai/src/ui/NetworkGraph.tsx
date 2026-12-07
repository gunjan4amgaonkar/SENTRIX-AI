import { useEffect, useMemo, useRef, useState, useCallback } from 'react';
import { forceSimulation, forceLink, forceManyBody, forceCollide, forceX, forceY } from 'd3-force';
import type { Simulation, SimulationNodeDatum } from 'd3-force';
import type { GNode, GEdge, Cluster, EntityType } from '../engine';
import { TYPE_COLOR, TypeIcon, SEV_COLOR } from './kit';

type SimNode = GNode & SimulationNodeDatum;
const CLUSTER_COLORS = ['#22d3ee', '#9b8cff', '#f2b33d', '#34d399', '#f0828d', '#4c8dff'];
const hex = (r: number) => Array.from({ length: 6 }, (_, i) => { const a = (Math.PI / 3) * i - Math.PI / 6; return `${(r * Math.cos(a)).toFixed(1)},${(r * Math.sin(a)).toFixed(1)}`; }).join(' ');

export interface GraphProps {
  nodes: GNode[]; edges: GEdge[]; clusters: Cluster[]; selectedId: string | null; onSelect: (id: string | null) => void;
  hiddenTypes?: Set<string>; hideLeaves?: boolean; query?: string; compact?: boolean; focusSignal?: number;
}

export function NetworkGraph({ nodes, edges, clusters, selectedId, onSelect, hiddenTypes, hideLeaves, query, compact, focusSignal }: GraphProps) {
  const box = useRef<HTMLDivElement>(null); const [size, setSize] = useState({ w: 800, h: 560 });
  const [, setTick] = useState(0); const [view, setView] = useState({ k: 1, x: 0, y: 0 }); const [hover, setHover] = useState<string | null>(null); const [panning, setPanning] = useState(false);
  const simRef = useRef<Simulation<SimNode, undefined> | null>(null); const posRef = useRef(new Map<string, { x: number; y: number }>());
  const fitted = useRef(false); const simNodes = useRef<SimNode[]>([]);

  useEffect(() => { const el = box.current; if (!el) return; const ro = new ResizeObserver(() => setSize({ w: el.clientWidth || 800, h: el.clientHeight || 560 })); ro.observe(el); setSize({ w: el.clientWidth || 800, h: el.clientHeight || 560 }); return () => ro.disconnect(); }, []);

  // ---- visible subgraph -------------------------------------------------
  const { vn, ve } = useMemo(() => {
    const keep = (n: GNode) => {
      if (n.kind === 'incident' || n.kind === 'evidence') return true;
      if (hiddenTypes?.has(n.type)) return false;
      if (hideLeaves && n.incidents.length < 2 && !n.matched && !n.isNew) return false;
      return true;
    };
    const vn = nodes.filter(keep); const ids = new Set(vn.map(n => n.id));
    return { vn, ve: edges.filter(e => ids.has(e.source) && ids.has(e.target)) };
  }, [nodes, edges, hiddenTypes, hideLeaves]);

  const neighbors = useMemo(() => { const m = new Map<string, Set<string>>(); for (const e of ve) { (m.get(e.source) || m.set(e.source, new Set()).get(e.source)!).add(e.target); (m.get(e.target) || m.set(e.target, new Set()).get(e.target)!).add(e.source); } return m; }, [ve]);

  // ---- force simulation ---------------------------------------------------
  useEffect(() => {
    const sn: SimNode[] = vn.map(n => { const p = posRef.current.get(n.id); return { ...n, x: p?.x ?? (Math.random() - 0.5) * 300, y: p?.y ?? (Math.random() - 0.5) * 300 }; });
    simNodes.current = sn; const byId = new Map(sn.map(n => [n.id, n]));
    const links = ve.map(e => ({ source: byId.get(e.source)!, target: byId.get(e.target)!, kind: e.kind }));
    simRef.current?.stop();
    const sim = forceSimulation<SimNode>(sn)
      .force('link', forceLink<SimNode, any>(links).distance((l: any) => (l.kind === 'contains' ? 62 : l.kind === 'observed' ? 105 : 150)).strength((l: any) => (l.kind === 'pattern' ? 0.05 : 0.7)))
      .force('charge', forceManyBody<SimNode>().strength((n: SimNode) => (n.kind === 'incident' ? -330 : n.kind === 'evidence' ? -420 : -130)))
      .force('collide', forceCollide<SimNode>().radius((n: SimNode) => (n.kind === 'incident' ? 26 : 16)))
      .force('x', forceX<SimNode>(0).strength(0.045)).force('y', forceY<SimNode>(0).strength(0.06)).alphaDecay(0.035);
    let raf = 0;
    sim.on('tick', () => { for (const n of sn) posRef.current.set(n.id, { x: n.x!, y: n.y! }); cancelAnimationFrame(raf); raf = requestAnimationFrame(() => setTick(t => t + 1)); });
    sim.on('end', () => { if (!fitted.current && !compact) { fit(); } });
    simRef.current = sim; sim.alpha(posRef.current.size ? 0.5 : 1).restart();
    if (!fitted.current) setTimeout(() => { fit(); fitted.current = true; }, 700);
    return () => { sim.stop(); cancelAnimationFrame(raf); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vn, ve]);

  const fit = useCallback(() => {
    const ps = simNodes.current.filter(n => n.x != null); if (!ps.length) return;
    const xs = ps.map(n => n.x!), ys = ps.map(n => n.y!); const x0 = Math.min(...xs) - 60, x1 = Math.max(...xs) + 60, y0 = Math.min(...ys) - 60, y1 = Math.max(...ys) + 70;
    const k = Math.min(size.w / (x1 - x0), size.h / (y1 - y0), compact ? 1.4 : 1.6) * 0.94;
    setView({ k, x: size.w / 2 - ((x0 + x1) / 2) * k, y: size.h / 2 - ((y0 + y1) / 2) * k });
  }, [size, compact]);
  useEffect(() => { fitted.current = false; }, [nodes.length]);
  useEffect(() => { if (focusSignal !== undefined) fit(); /* eslint-disable-next-line */ }, [focusSignal]);

  // ---- interaction ----------------------------------------------------------
  const svgRef = useRef<SVGSVGElement>(null);
  const toWorld = (cx: number, cy: number) => { const r = svgRef.current!.getBoundingClientRect(); return { x: (cx - r.left - view.x) / view.k, y: (cy - r.top - view.y) / view.k }; };
  const onWheel = (e: React.WheelEvent) => { if (compact) return; const r = svgRef.current!.getBoundingClientRect(); const f = Math.exp(-e.deltaY * 0.0016); setView(v => { const k = Math.max(0.25, Math.min(3.5, v.k * f)); const mx = e.clientX - r.left, my = e.clientY - r.top; return { k, x: mx - ((mx - v.x) / v.k) * k, y: my - ((my - v.y) / v.k) * k }; }); };
  const drag = useRef<{ type: 'pan' | 'node'; id?: string; sx: number; sy: number; vx: number; vy: number; moved: boolean } | null>(null);
  const down = (e: React.PointerEvent, id?: string) => {
    e.stopPropagation(); (e.currentTarget as Element).setPointerCapture?.(e.pointerId);
    drag.current = { type: id ? 'node' : 'pan', id, sx: e.clientX, sy: e.clientY, vx: view.x, vy: view.y, moved: false };
    if (id) { const n = simNodes.current.find(n => n.id === id)!; n.fx = n.x; n.fy = n.y; simRef.current?.alphaTarget(0.25).restart(); } else setPanning(true);
  };
  const move = (e: React.PointerEvent) => {
    const d = drag.current; if (!d) return; if (Math.abs(e.clientX - d.sx) + Math.abs(e.clientY - d.sy) > 3) d.moved = true;
    if (d.type === 'pan') setView(v => ({ ...v, x: d.vx + e.clientX - d.sx, y: d.vy + e.clientY - d.sy }));
    else { const n = simNodes.current.find(n => n.id === d.id)!; const w = toWorld(e.clientX, e.clientY); n.fx = w.x; n.fy = w.y; }
  };
  const up = () => {
    const d = drag.current; drag.current = null; setPanning(false); if (!d) return;
    if (d.type === 'node') { const n = simNodes.current.find(n => n.id === d.id)!; n.fx = null; n.fy = null; simRef.current?.alphaTarget(0); if (!d.moved) onSelect(d.id!); }
    else if (!d.moved) onSelect(null);
  };

  const q = (query || '').trim().toLowerCase().replace(/[\[\]\s]/g, '');
  const match = (n: GNode) => !!q && (n.full.toLowerCase().replace(/[\[\]\s]/g, '').includes(q) || n.id.toLowerCase().includes(q));
  const active = hover ?? selectedId; const nb = active ? neighbors.get(active) : undefined;
  const dim = (id: string) => (active ? !(id === active || nb?.has(id)) : false);
  const clusterColor = new Map(clusters.map((c, i) => [c.id, CLUSTER_COLORS[i % CLUSTER_COLORS.length]]));
  const pos = (id: string) => posRef.current.get(id);

  const halos = clusters.map(c => {
    const ps = c.incidentIds.map(i => pos(`inc:${i}`)).filter(Boolean) as { x: number; y: number }[]; if (ps.length < 2) return null;
    const cx = ps.reduce((a, p) => a + p.x, 0) / ps.length, cy = ps.reduce((a, p) => a + p.y, 0) / ps.length; const r = Math.max(...ps.map(p => Math.hypot(p.x - cx, p.y - cy))) + 52;
    return { c, cx, cy, r, col: clusterColor.get(c.id)! };
  }).filter(Boolean) as { c: Cluster; cx: number; cy: number; r: number; col: string }[];

  return (
    <div ref={box} style={{ position: 'absolute', inset: 0 }}>
      <svg ref={svgRef} className={panning ? 'drag' : ''} onPointerDown={e => down(e)} onPointerMove={move} onPointerUp={up} onPointerLeave={() => { if (drag.current?.type === 'pan') up(); }} onWheel={onWheel} role="img" aria-label="Scam DNA network graph of incidents and shared identifiers">
        <defs>
          <filter id="glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="3.5" result="b" /><feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge></filter>
        </defs>
        <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
          {!compact && halos.map(h => (
            <g key={h.c.id} opacity={active ? 0.35 : 1}>
              <circle cx={h.cx} cy={h.cy} r={h.r} fill={h.col} fillOpacity=".045" stroke={h.col} strokeOpacity=".35" strokeDasharray="4 6" />
              <text x={h.cx} y={h.cy - h.r - 7} textAnchor="middle" fill={h.col} fontSize="10.5" fontWeight="700" letterSpacing=".1em" opacity=".9">{h.c.id} · {h.c.incidentIds.length} INCIDENTS{h.c.bridges ? ' · CROSS-CATEGORY' : ''}</text>
            </g>
          ))}
          {ve.map(e => {
            const a = pos(e.source), b = pos(e.target); if (!a || !b) return null;
            const hot = active && (e.source === active || e.target === active); const faded = active && !hot;
            const stroke = e.kind === 'observed' ? '#22d3ee' : e.kind === 'pattern' ? '#f2b33d' : hot ? '#a9c4ff' : '#4c6bb0';
            return <line key={e.id} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={stroke} strokeWidth={hot ? 1.8 : e.kind === 'contains' ? 1 : 1.5} strokeOpacity={faded ? 0.07 : e.kind === 'contains' ? 0.42 : 0.85} strokeDasharray={e.kind === 'contains' ? undefined : '5 5'} />;
          })}
          {vn.map(n => {
            const p = pos(n.id); if (!p) return null; const sel = n.id === selectedId; const m = match(n); const faded = dim(n.id) || (!!q && !m && n.kind !== 'evidence');
            const col = n.kind === 'incident' ? (clusterColor.get(n.cluster || '') || TYPE_COLOR.incident) : TYPE_COLOR[n.type];
            const r = n.kind === 'incident' ? 15 : n.kind === 'evidence' ? 19 : 7 + Math.min(n.incidents.length, 4) * 1.6;
            const showLabel = n.kind !== 'entity' || n.incidents.length >= 2 || n.id === active || nb?.has(n.id) || m || n.isNew || n.matched || view.k > 1.4;
            return (
              <g key={n.id} transform={`translate(${p.x},${p.y})`} opacity={faded ? 0.14 : 1} onPointerDown={e => down(e, n.id)} onPointerEnter={() => setHover(n.id)} onPointerLeave={() => setHover(null)} style={{ cursor: 'pointer' }}>
                {(sel || m) && <circle r={r + 8} fill="none" stroke={m ? '#f2b33d' : '#fff'} strokeWidth="1.5" strokeOpacity=".9" strokeDasharray={m ? '3 3' : undefined} />}
                {n.kind === 'evidence' && <circle r={r + 7} fill="none" stroke="#22d3ee" strokeOpacity=".5"><animate attributeName="r" values={`${r + 4};${r + 16};${r + 4}`} dur="2.4s" repeatCount="indefinite" /><animate attributeName="stroke-opacity" values=".6;0;.6" dur="2.4s" repeatCount="indefinite" /></circle>}
                {n.kind === 'incident' ? <polygon points={hex(r)} fill="#0b1630" stroke={col} strokeWidth="2" filter={sel ? 'url(#glow)' : undefined} /> : <circle r={r} fill={n.kind === 'evidence' ? '#0c2a3a' : '#0b1630'} stroke={col} strokeWidth={n.isNew ? 2.2 : 1.6} strokeDasharray={n.isNew ? '3 2' : undefined} filter={sel || n.matched ? 'url(#glow)' : undefined} />}
                {n.kind === 'incident' && <circle r="3.4" cx={0} cy={0} fill={SEV_COLOR[n.severity!]} />}
                {n.kind === 'evidence' && <g transform="translate(-9,-9)"><TypeIcon type="evidence" size={18} /></g>}
                {n.kind === 'entity' && <g transform={`translate(${-(r - 2.2)},${-(r - 2.2)})`}><TypeIcon type={n.type as EntityType} size={(r - 2.2) * 2} /></g>}
                {showLabel && <text className="n-label" y={r + 12} textAnchor="middle" fill={n.kind === 'evidence' ? '#22d3ee' : undefined} style={n.kind === 'evidence' ? { fontWeight: 700, fontSize: 11 } : undefined}>{n.label}</text>}
                <title>{n.full}</title>
              </g>
            );
          })}
        </g>
      </svg>
      {!compact && <div className="gzoom"><button aria-label="Zoom in" onClick={() => setView(v => ({ ...v, k: Math.min(3.5, v.k * 1.25), x: size.w / 2 - ((size.w / 2 - v.x) / v.k) * v.k * 1.25, y: size.h / 2 - ((size.h / 2 - v.y) / v.k) * v.k * 1.25 }))}>+</button><button aria-label="Zoom out" onClick={() => setView(v => ({ ...v, k: Math.max(0.25, v.k / 1.25), x: size.w / 2 - ((size.w / 2 - v.x) / v.k) * (v.k / 1.25), y: size.h / 2 - ((size.h / 2 - v.y) / v.k) * (v.k / 1.25) }))}>−</button><button aria-label="Fit to view" onClick={fit}>⤢</button></div>}
    </div>
  );
}
