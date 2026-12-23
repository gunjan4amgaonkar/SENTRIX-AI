import { publicConfig } from './_llm.js';
export default function handler(_req, res) {
  res.setHeader('cache-control', 'no-store');
  res.status(200).json({ ok: true, mode: 'serverless', engine_version: 'in-browser', llm: publicConfig(), stored_analyses: 0 });
}
