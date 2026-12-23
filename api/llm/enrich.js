import { enrich, LlmError } from '../_llm.js';
const hits = new Map(); // best-effort per-instance rate limit (protects the free API quota)
const limited = ip => { const now = Date.now(); const a = (hits.get(ip) || []).filter(t => now - t < 60000); a.push(now); hits.set(ip, a); if (hits.size > 500) hits.clear(); return a.length > 12; };
export default async function handler(req, res) {
  res.setHeader('cache-control', 'no-store');
  if (req.method !== 'POST') { res.status(405).json({ detail: 'Use POST' }); return; }
  const ip = String(req.headers['x-forwarded-for'] || 'x').split(',')[0].trim();
  if (limited(ip)) { res.status(429).json({ detail: 'Too many Level-2 requests. Please wait a minute.' }); return; }
  let body = req.body; if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = null; } }
  if (!body || typeof body.text !== 'string' || !body.text.trim() || body.text.length > 50000) { res.status(422).json({ detail: 'Request needs a non-empty "text" (max 50000 chars).' }); return; }
  try { res.status(200).json(await enrich(body)); }
  catch (e) { const st = e instanceof LlmError ? e.status : 502; res.status(st).json({ detail: e instanceof LlmError ? e.message : 'Level-2 request failed' }); }
}
