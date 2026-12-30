// Build + dev server (esbuild). `node build.mjs` -> dist/ ; `node build.mjs --serve` -> http://localhost:5173 (proxies /api -> :8000)
import * as esbuild from 'esbuild';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

const serve = process.argv.includes('--serve');
const opts = {
  entryPoints: { 'assets/app': 'src/main.tsx' },
  outdir: 'dist', bundle: true, format: 'iife', target: 'es2020', jsx: 'automatic', loader: { '.json': 'json' },
  minify: !serve, sourcemap: serve, logLevel: 'info', define: { 'process.env.NODE_ENV': serve ? '"development"' : '"production"' },
};
const STATIC = ['sentinel-theme.css', 'sentinel-premium.css', 'manifest.webmanifest', 'sw.js', 'icon.svg', 'icon-192.png', 'icon-512.png', 'icon-maskable-512.png']; // referenced by index.html / the PWA manifest; copied only if present
const copy = () => { fs.mkdirSync('dist/assets', { recursive: true }); fs.copyFileSync('index.html', 'dist/index.html'); for (const f of STATIC) if (fs.existsSync(f)) fs.copyFileSync(f, path.join('dist', f)); if (fs.existsSync('fonts')) { fs.mkdirSync('dist/fonts', { recursive: true }); for (const f of fs.readdirSync('fonts')) fs.copyFileSync(path.join('fonts', f), path.join('dist/fonts', f)); } };
if (!serve) { await esbuild.build(opts); copy(); console.log('built -> dist/'); }
else {
  const ctx = await esbuild.context({ ...opts, plugins: [{ name: 'post', setup(b) { b.onEnd(() => { try { copy(); } catch {} }); } }] });
  await ctx.watch();
  const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.map': 'application/json' };
  http.createServer((req, res) => {
    if (req.url.startsWith('/api')) {
      const p = http.request({ host: '127.0.0.1', port: 8000, path: req.url, method: req.method, headers: req.headers }, r => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
      p.on('error', () => { res.writeHead(502); res.end('{"error":"backend offline"}'); }); req.pipe(p); return;
    }
    let f = path.join('dist', req.url.split('?')[0]); if (f.endsWith(path.sep) || !fs.existsSync(f)) f = 'dist/index.html';
    res.writeHead(200, { 'content-type': types[path.extname(f)] || 'application/octet-stream' }); fs.createReadStream(f).pipe(res);
  }).listen(5173, () => console.log('dev server: http://localhost:5173  (API proxied to :8000)'));
}
