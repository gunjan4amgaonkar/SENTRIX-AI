/** Client-side PDF investigation report (pdf-lib). Works offline — no server, no network. */
import { PDFDocument, StandardFonts, rgb } from 'pdf-lib';
import type { PDFFont, PDFPage } from 'pdf-lib';
import type { AnalysisResult } from '../engine';
import { defang } from '../engine';
import { catLabel } from './kit';
import type { LlmResult } from './api';

const clean = (s: string) => s.replace(/₹/g, 'Rs ').replace(/[‘’]/g, "'").replace(/[“”]/g, '"').replace(/…/g, '...').replace(/[→⇒]/g, '->').replace(/[–—]/g, '-').replace(/[•]/g, '*').replace(/[^\x20-\x7E\xA0-\xFF\n]/g, '?');
const C = { ink: rgb(0.05, 0.08, 0.15), mute: rgb(0.38, 0.43, 0.55), line: rgb(0.82, 0.86, 0.93), navy: rgb(0.03, 0.06, 0.13), cyan: rgb(0.13, 0.83, 0.93), blue: rgb(0.1, 0.31, 0.77), HIGH: rgb(0.78, 0.24, 0.3), MEDIUM: rgb(0.8, 0.55, 0.1), LOW: rgb(0.1, 0.6, 0.45), amberBg: rgb(1, 0.97, 0.9), bg: rgb(0.96, 0.97, 0.99) };

export async function buildReportPdf(a: AnalysisResult, llm?: LlmResult | null): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  doc.setTitle(`SENTINEL AI Evidence Report ${a.id}`); doc.setProducer('SENTINEL AI'); doc.setCreator('SENTINEL AI');
  const F = await doc.embedFont(StandardFonts.Helvetica), B = await doc.embedFont(StandardFonts.HelveticaBold), M = await doc.embedFont(StandardFonts.Courier);
  const W = 595.28, H = 841.89, MX = 42, CW = W - MX * 2;
  let page: PDFPage = doc.addPage([W, H]); let y = H - 42;
  const newPage = () => { page = doc.addPage([W, H]); y = H - 48; };
  const need = (h: number) => { if (y - h < 56) newPage(); };
  const wrap = (s: string, font: PDFFont, size: number, width: number): string[] => {
    const out: string[] = [];
    for (const para of clean(s).split('\n')) {
      let line = '';
      for (const word of para.split(/(\s+)/)) {
        let w = word;
        while (font.widthOfTextAtSize(w, size) > width) { // hard-break very long tokens
          let i = w.length - 1; while (i > 1 && font.widthOfTextAtSize(w.slice(0, i), size) > width) i--;
          if (line) { out.push(line.trimEnd()); line = ''; } out.push(w.slice(0, i)); w = w.slice(i);
        }
        if (font.widthOfTextAtSize(line + w, size) > width && line.trim()) { out.push(line.trimEnd()); line = w.trimStart(); } else line += w;
      }
      out.push(line.trimEnd());
    }
    return out;
  };
  const text = (s: string, o: { size?: number; font?: PDFFont; color?: ReturnType<typeof rgb>; x?: number; width?: number; lh?: number } = {}) => {
    const size = o.size ?? 9.5, font = o.font ?? F, lh = o.lh ?? size * 1.42, x = o.x ?? MX, width = o.width ?? CW - (x - MX);
    for (const ln of wrap(s, font, size, width)) { need(lh); page.drawText(ln, { x, y: y - size, size, font, color: o.color ?? C.ink }); y -= lh; }
  };
  const h2 = (s: string) => { need(34); y -= 8; page.drawText(clean(s.toUpperCase()), { x: MX, y: y - 10, size: 9.5, font: B, color: C.blue }); y -= 15; page.drawLine({ start: { x: MX, y }, end: { x: W - MX, y }, thickness: 0.7, color: C.line }); y -= 7; };

  // ---- header band ------------------------------------------------------
  page.drawRectangle({ x: 0, y: H - 92, width: W, height: 92, color: C.navy });
  page.drawRectangle({ x: 0, y: H - 94, width: W, height: 2.5, color: C.cyan });
  page.drawText('SENTINEL AI', { x: MX, y: H - 40, size: 20, font: B, color: rgb(1, 1, 1) });
  page.drawText('EVIDENCE INVESTIGATION REPORT', { x: MX, y: H - 58, size: 9.5, font: B, color: C.cyan });
  page.drawText(clean(`Report ${a.id}   |   Generated ${new Date().toLocaleString()}   |   Engine ${a.engine.name} v${a.engine.version} (${a.engine.mode})`), { x: MX, y: H - 76, size: 7.5, font: F, color: rgb(0.65, 0.72, 0.88) });
  y = H - 112;

  // ---- verdict ----------------------------------------------------------
  const sev = a.score.severity; const col = C[sev];
  page.drawRectangle({ x: MX, y: y - 66, width: CW, height: 66, color: C.bg, borderColor: C.line, borderWidth: 0.8 });
  page.drawRectangle({ x: MX, y: y - 66, width: 6, height: 66, color: col });
  page.drawText(String(a.score.total), { x: MX + 22, y: y - 44, size: 34, font: B, color: col });
  page.drawText('/ 100', { x: MX + 22 + B.widthOfTextAtSize(String(a.score.total), 34) + 4, y: y - 44, size: 10, font: F, color: C.mute });
  page.drawText(`THREAT SEVERITY: ${sev}`, { x: MX + 150, y: y - 24, size: 13, font: B, color: col });
  page.drawText(clean(catLabel(a.category.primary.id)), { x: MX + 150, y: y - 40, size: 10.5, font: B, color: C.ink });
  page.drawText(clean(`Signal corroboration ${Math.round(a.score.confidence * 100)}%  |  Scam DNA ${a.dna.code}  |  ${a.entities.length} entities  |  ${a.matches.length} related incident(s)`), { x: MX + 150, y: y - 55, size: 8, font: F, color: C.mute });
  y -= 82;

  // ---- executive summary ----------------------------------------------------
  h2('Executive summary');
  const conn = a.explanation.find(e => e.startsWith('Potential connection detected'));
  if (conn) { const lines = wrap(conn, B, 9.5, CW - 16); need(lines.length * 13 + 12); page.drawRectangle({ x: MX, y: y - lines.length * 13 - 6, width: CW, height: lines.length * 13 + 8, color: C.amberBg, borderColor: rgb(0.9, 0.75, 0.4), borderWidth: 0.7 }); y -= 4; for (const l of lines) { page.drawText(l, { x: MX + 8, y: y - 9, size: 9.5, font: B, color: rgb(0.45, 0.28, 0) }); y -= 13; } y -= 8; }
  for (const w of a.matchWarnings) text('! ' + w, { color: C.HIGH, size: 9 });
  for (const e of a.explanation.filter(e => e !== conn).slice(0, 5)) text('- ' + e, { size: 9 });

  h2('Evidence (as submitted — links defanged, never active)');
  const ev = a.text.replace(/https?:\/\//gi, m => m.replace(/t/gi, 'x'));
  const evLines = wrap(ev, M, 8.5, CW - 16).slice(0, 40);
  need(evLines.length * 12 + 10); page.drawRectangle({ x: MX, y: y - evLines.length * 12 - 6, width: CW, height: evLines.length * 12 + 8, color: C.bg, borderColor: C.line, borderWidth: 0.6 }); y -= 4;
  for (const l of evLines) { page.drawText(l, { x: MX + 8, y: y - 8.5, size: 8.5, font: M, color: C.ink }); y -= 12; } y -= 8;

  // ---- entities ------------------------------------------------------------------
  h2('Extracted & normalized entities');
  if (!a.entities.length) text('No digital identifiers were extracted.', { color: C.mute });
  const cols = [MX, MX + 70, MX + 128, W - MX - 92, W - MX - 40]; const SHORT: Record<string, string> = { phone: 'Phone', email: 'Email', upi: 'UPI ID', bank_account: 'Bank A/c', ifsc: 'IFSC', domain: 'Domain', url: 'URL', short_url: 'Short URL', ip: 'IP', org: 'Org' }; const hdr = ['Class', 'Type', 'Normalized value (defanged where applicable)', 'Seen before', 'Conf.'];
  need(16); hdr.forEach((t, i) => page.drawText(t, { x: cols[i], y: y - 8, size: 7.5, font: B, color: C.mute })); y -= 14;
  for (const e of a.entities) {
    const hist = a.entityHistory.find(h => h.entity.id === e.id); const valLines = wrap(e.display, M, 8, cols[3] - cols[2] - 6); const rowH = Math.max(14, valLines.length * 11 + 4);
    need(rowH); page.drawText(clean(e.cls), { x: cols[0], y: y - 9, size: 8, font: F, color: C.mute }); page.drawText(SHORT[e.type], { x: cols[1], y: y - 9, size: 8, font: B });
    valLines.forEach((l, i) => page.drawText(l, { x: cols[2], y: y - 9 - i * 11, size: 8, font: M }));
    page.drawText(hist ? `${hist.incidents.length} incident(s)` : '-', { x: cols[3], y: y - 9, size: 8, font: hist ? B : F, color: hist ? C.HIGH : C.mute }); page.drawText(`${Math.round(e.confidence * 100)}%`, { x: cols[4], y: y - 9, size: 8, font: F });
    y -= rowH; page.drawLine({ start: { x: MX, y: y + 1 }, end: { x: W - MX, y: y + 1 }, thickness: 0.4, color: C.line });
  }
  if (a.ambiguous.length) { y -= 4; text(`Ambiguous (not used for matching): ${a.ambiguous.map(x => defang(x.raw)).join(', ')}`, { size: 8, color: C.mute }); }

  // ---- indicators & score ----------------------------------------------------------
  h2('Detected scam patterns');
  if (!a.indicators.length) text('No recognised scam patterns.', { color: C.mute });
  for (const h of [...a.indicators].sort((x, y2) => y2.points - x.points)) { need(30); page.drawText(clean(`${h.label}`), { x: MX, y: y - 9, size: 9.5, font: B }); const pt = `+${h.points}`; page.drawText(pt, { x: W - MX - B.widthOfTextAtSize(pt, 9.5), y: y - 9, size: 9.5, font: B, color: C.MEDIUM }); y -= 13; text(h.why, { size: 8.5, color: C.mute }); if (h.evidence.length) text('Evidence: ' + h.evidence.slice(0, 3).map(e => `"${e}"`).join('  '), { size: 8, font: M }); y -= 4; }
  h2('Explainable score ledger');
  for (const f of a.score.factors) { need(13); page.drawText(clean(f.label), { x: MX, y: y - 9, size: 8.5, font: F }); const s = (f.points > 0 ? '+' : '') + f.points; page.drawText(s, { x: W - MX - B.widthOfTextAtSize(s, 8.5), y: y - 9, size: 8.5, font: B, color: f.points > 0 ? C.HIGH : f.points < 0 ? C.LOW : C.mute }); y -= 12.5; }
  need(30); y -= 3; page.drawLine({ start: { x: MX, y }, end: { x: W - MX, y }, thickness: 0.7, color: C.mute }); y -= 4;
  text(`Raw sum ${a.score.raw}  ->  diminishing-returns compression above 70  ->  final score ${a.score.total}/100  ->  ${sev} (LOW < 30 <= MEDIUM < 60 <= HIGH).`, { size: 8.5, font: B });

  // ---- case DB -------------------------------------------------------------------------
  h2('Cross-incident matches — SYNTHETIC DEMO case database');
  if (!a.matches.length) text('No related incidents in the case database. This does not indicate the message is legitimate.', { color: C.mute });
  for (const m of a.matches) {
    need(48); page.drawText(clean(`${m.incident.id}  |  ${catLabel(m.incident.category)}  |  ${m.incident.date}  |  ${m.incident.severity}`), { x: MX, y: y - 9, size: 9, font: B });
    const cf = `${Math.round(m.confidence * 100)}% ${m.kind === 'identifier' ? 'identifier match' : 'pattern only'}`; page.drawText(cf, { x: W - MX - B.widthOfTextAtSize(cf, 9), y: y - 9, size: 9, font: B, color: m.kind === 'identifier' ? C.HIGH : C.MEDIUM }); y -= 14;
    for (const b of m.breakdown) text(`- ${b.label}  (weight ${b.weight})`, { size: 8, x: MX + 8, font: F });
    y -= 4;
  }

  h2('Scam DNA (identifier-free genome)');
  text(`${a.dna.code}   ` + a.dna.genes.map(g => `${g.gene}: ${g.value}`).join('   |   '), { size: 8.5, font: M });
  text('Two incidents with the same DNA code share the same scam "kit" (lure, pressure tactic, payment channel, delivery vector, impersonation) even when they use different phone numbers, UPI IDs or domains.', { size: 8.5, color: C.mute });

  h2('Recommended actions — for the recipient');
  for (const r of a.recommendations.user) text('- ' + r, { size: 9 });
  h2('Recommended actions — for investigators');
  for (const r of a.recommendations.investigator) text('- ' + r, { size: 9 });

  if (llm) { h2('Level 2 — LLM contextual analysis (advisory, validated)'); text(`${llm.provider} / ${llm.model}. ${llm.rationale}`, { size: 8.5 }); for (const r of llm.contextual_risks) text('- ' + r, { size: 8.5 }); text(llm.disclaimer, { size: 8, color: C.mute }); }

  h2('Methodology & limitations');
  text('Entities are extracted with deterministic regular expressions, validation and context rules. The 0-100 score is the sum of named, weighted factors (shown above); no language model produced any number in this report unless explicitly labelled Level 2. Case-database matches are real set intersections against a SYNTHETIC demo dataset and are leads, not proof. This report does not assert that any real-world identifier is fraudulent; verify with banks, telecom operators and the National Cyber Crime Helpline (1930) before any action.', { size: 8.5, color: C.mute });

  const n = doc.getPageCount();
  doc.getPages().forEach((p, i) => { p.drawLine({ start: { x: MX, y: 36 }, end: { x: W - MX, y: 36 }, thickness: 0.5, color: C.line }); p.drawText(clean(`SENTINEL AI  |  ${a.id}  |  Synthetic demo intelligence is labelled; no real-world identifier is asserted fraudulent`), { x: MX, y: 24, size: 7, font: F, color: C.mute }); const t = `Page ${i + 1} of ${n}`; p.drawText(t, { x: W - MX - F.widthOfTextAtSize(t, 7), y: 24, size: 7, font: F, color: C.mute }); });
  return doc.save();
}

export function downloadBlob(data: BlobPart, name: string, type: string) {
  const url = URL.createObjectURL(new Blob([data], { type })); const a = document.createElement('a'); a.href = url; a.download = name; a.rel = 'noopener'; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 4000);
}
export async function downloadReport(a: AnalysisResult, llm?: LlmResult | null) { const pdf = await buildReportPdf(a, llm); downloadBlob(pdf as BlobPart, `SENTINEL-Report-${a.id}.pdf`, 'application/pdf'); }
