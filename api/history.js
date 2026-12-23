// Serverless deployment keeps history in the browser only (localStorage). This endpoint exists so the optional sync call succeeds quietly.
export default function handler(_req, res) { res.setHeader('cache-control', 'no-store'); res.status(200).json({ ok: true, stored: false }); }
