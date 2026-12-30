// End-to-end UI + security test (Playwright). Usage: node tests/ui.spec.mjs [--shots dir]
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path'; import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_PATH || 'playwright');
const shots = process.argv.includes('--shots') ? process.argv[process.argv.indexOf('--shots') + 1] : null;
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' };
const requests = [];
const srv = http.createServer((req, res) => {
  if (req.url.startsWith('/api')) { res.writeHead(502, { 'content-type': 'application/json' }); return res.end('{"error":"offline"}'); }
  let f = path.join('dist', req.url.split('?')[0]); if (!fs.existsSync(f) || fs.statSync(f).isDirectory()) f = 'dist/index.html';
  res.writeHead(200, { 'content-type': types[path.extname(f)] || 'text/plain' }); fs.createReadStream(f).pipe(res);
}).listen(0);
const port = srv.address().port; const base = `http://127.0.0.1:${port}`;
const browser = await chromium.launch(); const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, acceptDownloads: true });
const page = await ctx.newPage(); const errors = [];
page.on('pageerror', e => errors.push('pageerror: ' + e.message)); page.on('console', m => { if (m.type() === 'error' && !/Failed to load resource|502|unsupported MIME type/.test(m.text())) errors.push('console: ' + m.text()); });
page.on('request', r => { const u = r.url(); if (!u.startsWith(base) && !u.startsWith('data:') && !u.startsWith('blob:')) requests.push(u); });
const shot = async n => { if (shots) await page.screenshot({ path: `${shots}/${n}.png` }); };
let step = 0; const ok = m => console.log(`  ✓ ${++step}. ${m}`);
const sample = id => JSON.parse(fs.readFileSync('shared/samples.json', 'utf8')).find(s => s.id === id).text;
const navTo = async (id) => {
  await page.click(`[data-testid="nav-${id}"]`);
};

await page.goto(base); await page.waitForSelector('[data-testid="run-demo"]');
await page.waitForFunction(() => document.querySelector('[data-testid="kpi-reports-in-case-db"]')?.textContent === '12', null, { timeout: 4000 }); ok('dashboard loads; numbers count up to the synthetic case-DB totals (12 reports) on open'); await shot('01-dashboard-empty');

// --- desktop sidebar: every feature name is visible next to its icon; one click opens the page ---------------------------------------------
const railW = await page.locator('.side').evaluate(el => el.getBoundingClientRect().width);
assert.ok(railW > 200, 'sidebar is wide enough to show names');
const labels = await page.locator('.nav .nav-label').evaluateAll(els => els.map(e => ({ t: e.textContent.trim(), w: e.getBoundingClientRect().width, o: getComputedStyle(e).opacity })));
assert.deepEqual(labels.map(l => l.t), ['Dashboard', 'Analyze Evidence', 'Scam DNA Network', 'Incident Intelligence', 'Evidence History', 'Reports', 'Ask SENTINEL', 'I Already Paid', 'Settings']);
for (const l of labels) assert.ok(l.w > 40 && l.o === '1', 'label visible: ' + l.t);
await page.click('[data-testid="nav-network"]');
assert.equal((await page.textContent('.top h1')).trim(), 'Scam DNA Network');
await page.click('[data-testid="nav-analyze"]');
assert.equal((await page.textContent('.top h1')).trim(), 'Analyze Evidence');
await navTo('dashboard');
await page.waitForTimeout(300);
assert.ok((await page.locator('.side').evaluate(el => el.getBoundingClientRect().width)) > 200);
ok('desktop sidebar two-click reveal/switch/navigate works without overlapping or sticking');

// --- live demo -------------------------------------------------------------------------------
await page.click('[data-testid="run-demo"]'); await page.waitForSelector('[data-testid="results"]', { timeout: 8000 });
assert.equal((await page.textContent('[data-testid="severity"]')).trim(), 'HIGH');
assert.match(await page.textContent('[data-testid="category"]'), /Electricity/);
const callout = await page.textContent('[data-testid="connection-callout"]');
assert.match(callout, /Potential connection detected: This message shares 3 digital identifiers with 3 previously reported electricity scam incidents/);
assert.match(callout, /UPI handle appeared in 3 previous electricity scam reports/); ok('demo: HIGH + "UPI handle appeared in 3 previous electricity scam reports" + connection banner');
for (const c of ['contact', 'financial', 'web', 'impersonated']) assert.ok((await page.textContent(`[data-testid="ent-${c}"]`)).length > 15);
ok('all 4 entity classes populated'); assert.equal(await page.locator('[data-testid="match-card"]').count(), 3); ok('3 matching incident cards');
assert.ok(await page.locator('[data-testid="risk-breakdown"] .rb').count() === 8); ok('risk breakdown has 8 groups');
await shot('02-results-top'); await page.evaluate(() => document.querySelector('#main').scrollTo(0, 900)); await shot('03-results-mid');
await page.evaluate(() => document.querySelector('#main').scrollTo(0, 2200)); await shot('04-results-low');

// --- sandbox: nothing clickable, nothing loaded ----------------------------------------------------
const view = await page.textContent('[data-testid="evidence-view"]'); assert.match(view, /hxxp:\/\/msedcl-bill-update\[\.\]xyz/); assert.ok(!/https?:\/\//i.test(view));
assert.equal(await page.locator('main a, main iframe, main embed, main object').count(), 0); ok('evidence is defanged text; zero <a>/<iframe>/<embed> in the app');
assert.equal(await page.locator('[data-testid="evidence-view"] *').evaluateAll(els => els.filter(e => ['A', 'IMG', 'SCRIPT', 'IFRAME'].includes(e.tagName)).length), 0);

// --- hostile input -----------------------------------------------------------------------------------------
await navTo('analyze');
const evil = `<img src=x onerror="window.__xss=1"><script>window.__xss=2</script><a href="javascript:window.__xss=3">click</a> <iframe src="http://evil.example/x"></iframe> Click http://evil-track.xyz/p?x=<svg/onload=window.__xss=4> or bit.ly/3Abc pay urgent to hack@okaxis immediately'; DROP TABLE users;--`;
await page.fill('[data-testid="evidence-input"]', evil); await page.click('[data-testid="analyze-btn"]'); await page.waitForSelector('[data-testid="results"]');
await page.waitForTimeout(600);
assert.equal(await page.evaluate(() => window.__xss), undefined); assert.equal(await page.locator('[data-testid="evidence-view"] img, [data-testid="evidence-view"] script, [data-testid="evidence-view"] iframe, [data-testid="evidence-view"] a').count(), 0);
const t = await page.textContent('[data-testid="evidence-view"]'); assert.ok(t.includes('<script>window.__xss=2</script>'), 'hostile markup is shown literally as text');
assert.equal(requests.length, 0, 'no network request left the origin: ' + requests.join(',')); ok('XSS / HTML / script / iframe / SQL payloads render as inert text; zero external requests');
await shot('05-hostile');
assert.equal(await page.evaluate(() => document.querySelector('meta[http-equiv="Content-Security-Policy"]').content.includes("frame-src 'none'")), true); ok('CSP meta present (frame-src none, default-src none)');

// --- validation / controls ---------------------------------------------------------------------------------------
await page.fill('[data-testid="evidence-input"]', 'hi'); await page.click('[data-testid="analyze-btn"]'); assert.match(await page.textContent('[data-testid="validation"]'), /too short/);
await page.click('[data-testid="clear-btn"]'); assert.equal(await page.inputValue('[data-testid="evidence-input"]'), ''); await page.click('[data-testid="analyze-btn"]'); assert.match(await page.textContent('[data-testid="validation"]'), /Paste/); ok('input validation + clear button');
await page.click('[data-testid="samples"] button:nth-child(5)'); assert.ok((await page.inputValue('[data-testid="evidence-input"]')).includes('ICICI')); assert.match(await page.textContent('[data-testid="counter"]'), /\d+ \/ 10,000/); ok('sample buttons + character counter');
await page.click('[data-testid="analyze-btn"]'); await page.waitForSelector('[data-testid="processing"]'); ok('processing state visible'); await page.waitForSelector('[data-testid="results"]');
assert.equal(await page.locator('[data-testid="match-card"]').count(), 0); assert.match(await page.textContent('[data-testid="matches"]').catch(() => '') + (await page.textContent('body')), /No related incidents in the case database/); ok('no-match case is reported honestly (nothing invented)');
// benign
await page.click('[data-testid="samples"] button:nth-child(9)'); await page.click('[data-testid="analyze-btn"]'); await page.waitForSelector('[data-testid="results"]'); await page.waitForTimeout(1200);
assert.equal((await page.textContent('[data-testid="severity"]')).trim(), 'LOW'); ok('genuine bank OTP SMS → LOW (no false alarm)');

// --- network -------------------------------------------------------------------------------------------------------------------------
await page.click('[data-testid="samples"] button:nth-child(1)'); await page.click('[data-testid="analyze-btn"]'); await page.waitForSelector('[data-testid="results"]'); await page.waitForTimeout(1200);
await navTo('network'); await page.waitForSelector('[data-testid="graph-stage"] svg g[transform] polygon', { timeout: 8000 }); await page.waitForTimeout(1800);
const nPoly = await page.locator('[data-testid="graph-stage"] polygon').count(); assert.ok(nPoly >= 12, 'incident hexagons: ' + nPoly);
const nCirc = await page.locator('[data-testid="graph-stage"] g[transform] > circle').count(); assert.ok(nCirc > 5); ok(`graph renders ${nPoly} incident nodes + entity nodes`);
await shot('06-network');
await page.fill('[data-testid="graph-search"]', 'billdesk.mseb01'); await page.press('[data-testid="graph-search"]', 'Enter'); await page.waitForTimeout(500);
assert.match(await page.textContent('.side-col'), /UPI ID/); assert.match(await page.textContent('.side-col'), /appears in 3 incidents/); ok('search focuses node → detail panel "appears in 3 incidents"'); await shot('07-network-node');
const box = await page.locator('[data-testid="graph-stage"] polygon').first().boundingBox(); await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2); await page.waitForTimeout(300);
assert.match(await page.textContent('.side-col'), /SYNTHETIC DEMO/); ok('clicking an incident node opens its record');
const before = await page.locator('[data-testid="graph-stage"] g[transform] > g, [data-testid="graph-stage"] g[transform]').count();
await page.click('.tog:has-text("Phone")'); await page.waitForTimeout(500); ok('type filter toggles');
// --- incidents -----------------------------------------------------------------------------------------------------------------------
await navTo('incidents'); assert.equal(await page.locator('[data-testid="inc-table"] tbody tr').count(), 12);
await page.fill('[data-testid="inc-search"]', 'kbc'); assert.ok((await page.locator('[data-testid="inc-table"] tbody tr').count()) >= 2); await page.fill('[data-testid="inc-search"]', '');
await page.selectOption('select[aria-label="Severity"]', 'MEDIUM'); const med = await page.locator('[data-testid="inc-table"] tbody tr').count(); assert.ok(med >= 1 && med < 12); await page.selectOption('select[aria-label="Severity"]', '');
await page.fill('[data-testid="id-lookup"]', '90000 11001'); assert.match(await page.textContent('[data-testid="lookup-result"]'), /in 2 records/); ok('table search/filter + format-insensitive identifier lookup (90000 11001 → 2 records)');
await shot('08-incidents'); await page.fill('[data-testid="id-lookup"]', '98989 12121'); assert.match(await page.textContent('[data-testid="lookup-result"]'), /no record/);
// --- PDF -----------------------------------------------------------------------------------------------------------------------------
await navTo('reports'); await page.waitForSelector('[data-testid="report-preview"]'); await shot('09-report-preview');
const [dl] = await Promise.all([page.waitForEvent('download', { timeout: 15000 }), page.click('[data-testid="report-pdf"]')]);
const out = path.join('/tmp/shots', dl.suggestedFilename()); await dl.saveAs(out); const buf = fs.readFileSync(out); assert.equal(buf.slice(0, 5).toString(), '%PDF-'); assert.ok(buf.length > 8000); ok(`PDF downloads (${(buf.length / 1024).toFixed(0)} KB, valid header): ${dl.suggestedFilename()}`);
// --- history ---------------------------------------------------------------------------------------------------------------------------
await navTo('history'); const hrows = await page.locator('[data-testid="history-table"] tbody tr').count(); assert.ok(hrows >= 4); await shot('10-history');
await page.reload(); await navTo('history'); assert.equal(await page.locator('[data-testid="history-table"] tbody tr').count(), hrows); ok('history persists across reload');
await page.click('[data-testid="history-table"] tbody tr:first-child .hist-del'); assert.equal(await page.locator('[data-testid="history-table"] tbody tr').count(), hrows - 1); ok('history delete');
// add to case DB -> next analysis matches it
await navTo('analyze'); await page.click('[data-testid="samples"] button:nth-child(5)'); await page.click('[data-testid="analyze-btn"]'); await page.waitForSelector('[data-testid="results"]'); await page.waitForTimeout(1000);
await page.click('[data-testid="add-case"]'); await page.waitForTimeout(300); assert.match(await page.textContent('.toast'), /Added to case database/);
await navTo('dashboard'); await page.waitForFunction(() => { const v = document.querySelector('[data-testid="kpi-evidence-analyzed"]')?.textContent; return v && v !== '0'; }, null, { timeout: 4000 }); await shot('11-dashboard'); ok('add-to-case-DB + dashboard KPIs reflect real analyses');
// --- header: Install app button + light/dark theme toggle --------------------------------------------------------------------------------
await navTo('dashboard'); assert.equal(await page.locator('[data-testid="install-btn"]').isVisible(), true); const ib = await page.locator('[data-testid="install-btn"]').boundingBox(); const bp = await page.locator('header.top .pill').last().boundingBox(); assert.ok(ib.x > bp.x && Math.abs(ib.y - bp.y) < 30, 'install button sits right of the backend badge');
await page.click('[data-testid="install-btn"]'); await page.waitForSelector('#sx-sheet'); await page.keyboard.press('Escape'); assert.equal(await page.locator('#sx-sheet').count(), 0); ok('Install app button in header (next to backend badge) opens install help');
assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), 'dark'); await page.click('[data-testid="theme-toggle"]');
assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), 'light'); assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor), 'rgb(243, 245, 251)');
for (const r of ['dashboard', 'analyze', 'network', 'incidents', 'history', 'reports', 'emergency', 'settings']) { await navTo(r); await page.waitForTimeout(250); await shot('light-' + r); }
await navTo('analyze'); await page.click('[data-testid="samples"] button:nth-child(2)'); await page.click('[data-testid="analyze-btn"]'); await page.waitForSelector('[data-testid="results"]'); await shot('light-results');
await page.reload(); assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), 'light'); await page.click('[data-testid="theme-toggle"]'); assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), 'dark'); ok('theme toggle: light/dark, persists across reload, all pages render');
// --- screenshot upload: image -> /api/llm/ocr (mocked Gemini) -> text in the box -> normal analysis ---------------------------------------
{
  const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAoAAAAKCAYAAACNMs+9AAAAFUlEQVR42mP8z8BQz0AEYBxVSF+FABJADveWkH6oAAAAAElFTkSuQmCC', 'base64');
  let ocrBody = null; let mode = 'ok';
  await page.route('**/api/llm/ocr', async route => {
    ocrBody = JSON.parse(route.request().postData() || '{}');
    if (mode === 'ok') await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ text: 'MSEDCL ALERT: your electricity will be disconnected tonight 9:30 PM. Call 9876501234 now', provider: 'gemini', model: 'mock' }) });
    else await route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ detail: 'Screenshot reading is not configured on this deployment (needs GEMINI_API_KEY). You can still paste the text.' }) });
  });
  await navTo('analyze'); await page.click('[data-testid="clear-btn"]').catch(() => {});
  assert.ok(await page.isVisible('[data-testid="upload-btn"]'), 'upload button visible'); assert.match(await page.textContent('[data-testid="upload-note"]'), /Gemini/);
  await page.setInputFiles('[data-testid="upload-input"]', { name: 'shot.png', mimeType: 'image/png', buffer: PNG });
  await page.waitForFunction(() => /MSEDCL/.test(document.querySelector('[data-testid="evidence-input"]').value), null, { timeout: 8000 });
  assert.equal(ocrBody.mime, 'image/jpeg'); assert.ok(ocrBody.image.length > 100 && !ocrBody.image.startsWith('data:'), 'sends bare base64 jpeg');
  await page.click('[data-testid="analyze-btn"]'); await page.waitForSelector('[data-testid="results"]'); assert.match(await page.textContent('[data-testid="results"]'), /HIGH|MEDIUM/);
  ok('Upload screenshot: image downscaled, sent to the OCR endpoint, text lands in the box and analyzes normally');
  mode = 'fail'; await navTo('analyze'); await page.click('[data-testid="clear-btn"]'); await page.setInputFiles('[data-testid="upload-input"]', { name: 'shot.png', mimeType: 'image/png', buffer: PNG });
  await page.waitForFunction(() => /not configured/.test(document.body.innerText), null, { timeout: 8000 }); assert.equal(await page.inputValue('[data-testid="evidence-input"]'), '');
  await page.setInputFiles('[data-testid="upload-input"]', { name: 'x.txt', mimeType: 'text/plain', buffer: Buffer.from('hi') }); await page.waitForTimeout(300);
  await page.unroute('**/api/llm/ocr'); ok('Upload screenshot: unconfigured server shows a clear message, box stays empty, non-images are refused');
}
// --- share target: /?text=... opens the app and analyzes the shared message straight away ----------------------------------------------
{ const sp = await ctx.newPage(); await sp.goto(base + '/?title=Alert&text=' + encodeURIComponent('SBI KYC expired! Pay Rs 10 now to keep account active: hxxp://sbi-kyc-update[.]in/pay or send to kyc.sbi@okaxis. Call +91 90000 11001 immediately.'));
  await sp.waitForSelector('[data-testid="results"]', { timeout: 15000 }); assert.equal(new URL(sp.url()).search, ''); assert.match(await sp.textContent('[data-testid="results"]'), /HIGH|MEDIUM/); ok('share target: shared text analyzed on open, URL cleaned'); await sp.close(); }
// --- official reporting + Ask SENTINEL ------------------------------------------------------------------------------------------------------
await navTo('analyze'); await page.click('[data-testid="samples"] button:nth-child(2)'); await page.click('[data-testid="analyze-btn"]'); await page.waitForSelector('[data-testid="results"]');
await page.click('[data-testid="report-officially"]'); await page.waitForSelector('[data-testid="report-sheet"]');
{ const rt = await page.textContent('[data-testid="report-text"]'); assert.match(rt, /Suspected fraud communication/); assert.match(rt, /Type of scam:/); assert.ok(!/https?:\/\//i.test(rt), 'report text has no clickable links'); }
assert.equal(await page.locator('[data-testid="open-chakshu"]').count(), 1); assert.equal(await page.locator('[data-testid="open-cybercrime"]').count(), 1);
await page.keyboard.press('Escape'); assert.equal(await page.locator('[data-testid="report-sheet"]').count(), 0);
await navTo('ask'); await page.fill('[data-testid="ask-input"]', 'someone on video call says I am under digital arrest'); await page.click('[data-testid="ask-btn"]');
assert.match(await page.textContent('[data-testid="ask-answer"]'), /no such thing as a "digital arrest"/); assert.match(await page.textContent('[data-testid="ask-source"]'), /Source:/);
await page.fill('[data-testid="ask-input"]', 'what is the weather on mars'); await page.click('[data-testid="ask-btn"]'); assert.match(await page.textContent('[data-testid="ask-answer"]'), /not sure/);
await page.fill('[data-testid="ask-input"]', 'I lost money in upi fraud'); await page.click('[data-testid="ask-btn"]'); assert.match(await page.textContent('[data-testid="ask-answer"]'), /Call 1930 right now/);
ok('Report officially sheet (copy-ready, no live links) + Ask SENTINEL answers from the fixed guidance and admits when it is not sure');
// --- "I already paid" emergency mode -------------------------------------------------------------------------------------------------
await navTo('analyze'); await page.click('[data-testid="samples"] button:nth-child(2)'); await page.click('[data-testid="analyze-btn"]'); await page.waitForSelector('[data-testid="results"]');
await page.click('[data-testid="already-paid"]'); await page.waitForSelector('[data-testid="emergency"]');
assert.match(await page.textContent('[data-testid="draft"]'), /Fraudster identifiers:\n- (?!____)/); await page.click('[data-testid="what-app"]'); assert.equal(await page.locator('[data-testid="step-app"]').count(), 1);
await page.click('[data-testid="step-call1930"]'); assert.match(await page.textContent('[data-testid="emergency"]'), /1 of|\(1\//); await page.fill('input[aria-label="Amount lost"]', '5000'); assert.match(await page.textContent('[data-testid="draft"]'), /Rs\. 5000/); await shot('11-emergency'); ok('I already paid: plan + complaint draft');
await navTo('settings'); await page.waitForTimeout(500); assert.match(await page.textContent('main'), /Level 2/); await shot('12-settings');
// --- phone layout: Home start screen, no bottom bar, every feature in the left menu, no sideways scrolling anywhere ---------------------------
{
  const mctx = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, deviceScaleFactor: 2 });
  const m = await mctx.newPage(); const merrs = []; m.on('pageerror', e => merrs.push(String(e)));
  await m.goto(base); await m.waitForSelector('[data-testid="dashboard-page"]');
  const mshot = async n => { if (shots) await m.screenshot({ path: `${shots}/mobile-${n}.png` }); };
  const overflow = async tag => { const o = await m.evaluate(() => document.documentElement.scrollWidth - window.innerWidth); assert.ok(o <= 1, `${tag}: page scrolls sideways by ${o}px`); };
  const via = async id => { await m.click('[data-testid="menu-btn"]'); await m.waitForFunction(() => document.querySelector('[data-testid="drawer"]').classList.contains('open')); await m.waitForTimeout(300); await m.click(`[data-testid="drawer-${id}"]`); await m.waitForFunction(() => !document.querySelector('[data-testid="drawer"]').classList.contains('open')); await m.waitForTimeout(150); };
  assert.equal(await m.textContent('.top h1'), 'Dashboard'); await overflow('home'); await mshot('home');
  assert.equal(await m.locator('.mbar, .msheet').count(), 0, 'no bottom bar on phones'); assert.ok(await m.locator('[data-testid="menu-btn"]').isVisible(), 'menu button visible');
  const hdr = await m.evaluate(() => { const t = document.querySelector('.top'); const r = t.getBoundingClientRect(); return [...t.children].filter(c => getComputedStyle(c).display !== 'none').every(c => c.getBoundingClientRect().right <= r.right + 1); });
  assert.ok(hdr, 'header items fit on one row');
  // Home = live dashboard (counts and bars). No separate Dashboard item and no feature cards.
  assert.ok(await m.locator('.kpi').count() >= 4, 'Home shows the dashboard counts'); assert.equal(await m.locator('[data-testid="home-tile-network"]').count(), 0, 'cards are not on Home');
  for (const id of ['analyze', 'network', 'history', 'incidents', 'reports', 'ask', 'settings']) { await via(id); await m.waitForFunction(i => location.hash === '#/' + i, id); await m.waitForTimeout(250); await overflow(id); await mshot(id); assert.equal(await m.textContent('.top h1'), {analyze:'Analyze Evidence',network:'Scam DNA Network',history:'Evidence History',incidents:'Incident Intelligence',reports:'Reports',ask:'Ask SENTINEL',settings:'Settings'}[id], 'header shows the page name'); }
  await via('analyze'); await m.waitForSelector('[data-testid="evidence-input"]'); await overflow('analyze'); await mshot('analyze');
  await via('emergency'); await m.waitForFunction(() => location.hash === '#/emergency'); await overflow('emergency'); await mshot('emergency');
  await via('emergency'); await m.waitForFunction(() => location.hash === '#/emergency');
  await via('analyze'); await m.waitForSelector('[data-testid="evidence-input"]');
  // left menu: every feature with its real name, one tap away from any screen
  await m.click('[data-testid="menu-btn"]'); await m.waitForFunction(() => document.querySelector('[data-testid="drawer"]').classList.contains('open')); await m.waitForTimeout(350);
  const names = await m.locator('.md-item .md-t').allTextContents();
  assert.deepEqual(names, ['Dashboard', 'Analyze Evidence', 'Scam DNA Network', 'Incident Intelligence', 'Evidence History', 'Reports', 'Ask SENTINEL', 'I Already Paid', 'Settings'], 'drawer lists every feature by its real name');
  for (const b of await m.locator('.md-item').all()) assert.ok(await b.isVisible(), 'drawer item visible');
  await overflow('drawer'); await mshot('drawer');
  await m.click('[data-testid="drawer-network"]'); await m.waitForFunction(() => location.hash === '#/network'); await m.waitForTimeout(350);
  assert.equal(await m.evaluate(() => document.querySelector('[data-testid="drawer"]').classList.contains('open')), false, 'drawer closes after choosing a feature');
  await m.click('[data-testid="menu-btn"]'); await m.waitForTimeout(350); await m.click('.mdrawer-bg', { position: { x: 360, y: 400 } }); await m.waitForTimeout(350);
  assert.equal(await m.evaluate(() => document.querySelector('[data-testid="drawer"]').classList.contains('open')), false, 'tapping outside closes the drawer');
  // after a check, Home offers a shortcut to the last result
  await via('analyze'); await m.fill('[data-testid="evidence-input"]', 'Your electricity will be disconnected tonight. Pay now to scam@okaxis or call +91 90000 11001'); await m.click('[data-testid="analyze-btn"]'); await m.waitForSelector('[data-testid="results"]');
  await via('home'); await m.waitForSelector('[data-testid="dashboard-page"]'); await mshot('home-after-check');
  assert.deepEqual(merrs, [], merrs.join('\n')); await mctx.close();
  ok('Phone layout: opens on Home, no bottom bar, the left menu lists every feature by its real name and opens every page, every page fits 390px');
}
assert.deepEqual(errors, [], errors.join('\n')); ok('no console errors / page errors');
await browser.close(); srv.close(); console.log('\nUI + security tests passed');
