// Install button (PWA): Chrome/Edge/Android show the real install prompt, iPhone/iPad get an "Add to Home Screen" guide.
export {};
interface BIPEvent extends Event { prompt(): Promise<void>; userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>; }

const HIDE_KEY = 'sx-install-hidden-until';
let deferred: BIPEvent | null = null;
let box: HTMLDivElement | null = null;
let sheet: HTMLDivElement | null = null;

const isStandalone = () => window.matchMedia('(display-mode: standalone)').matches || (navigator as any).standalone === true;
const isIOS = () => /iphone|ipad|ipod/i.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const hiddenByUser = () => { try { return Number(localStorage.getItem(HIDE_KEY) || 0) > Date.now(); } catch { return false; } };

const STYLE_TEXT = `
#sentrix-install{display:none!important}
#sx-install{position:fixed;right:18px;bottom:calc(18px + env(safe-area-inset-bottom,0px));z-index:50;display:flex;align-items:stretch;border-radius:14px;overflow:hidden;box-shadow:0 14px 30px -10px rgba(106,92,255,.75);animation:sxIn .3s ease-out}
#sx-install button{border:0;cursor:pointer;color:#fff;font:600 13.5px/1 system-ui,-apple-system,"Segoe UI",sans-serif}
#sx-install .go{display:flex;align-items:center;gap:8px;padding:12px 16px;background:linear-gradient(135deg,#5b6cff,#8a6bff)}
#sx-install .go:hover{filter:brightness(1.1)}
#sx-install .go svg{width:17px;height:17px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
#sx-install .x{padding:0 11px;background:#3a3a8c;font-size:16px;opacity:.9}
#sx-install .x:hover{background:#46469c}
#sx-sheet{position:fixed;inset:0;z-index:70;display:grid;place-items:center;padding:16px;background:rgba(6,6,28,.7);backdrop-filter:blur(3px)}
#sx-sheet .card{width:min(380px,100%);background:#1d1d52;border:1px solid rgba(150,150,245,.3);border-radius:16px;padding:20px;color:#f1f1ff;font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;box-shadow:0 30px 60px -20px #000}
#sx-sheet h2{margin:0 0 4px;font-size:18px}
#sx-sheet p{margin:0 0 12px;color:#a3a5d6}
#sx-sheet ol{margin:0 0 16px;padding-left:20px}
#sx-sheet li{margin:6px 0}
#sx-sheet .ok{width:100%;padding:11px;border:0;border-radius:10px;cursor:pointer;color:#fff;font:600 14px system-ui,sans-serif;background:linear-gradient(135deg,#5b6cff,#8a6bff)}
@keyframes sxIn{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
@media(max-width:860px){#sx-install{bottom:calc(84px + env(safe-area-inset-bottom,0px))}}
@media(prefers-reduced-motion:reduce){#sx-install{animation:none}}
`;

function ensureStyle() {
  if (document.getElementById('sx-install-css')) return;
  const s = document.createElement('style'); s.id = 'sx-install-css'; s.textContent = STYLE_TEXT; document.head.appendChild(s);
}
function hide() { box?.remove(); box = null; }
function closeSheet() { sheet?.remove(); sheet = null; }

function openSheet() {
  closeSheet();
  const notSafari = /crios|fxios|edgios/i.test(navigator.userAgent);
  sheet = document.createElement('div'); sheet.id = 'sx-sheet';
  sheet.setAttribute('role', 'dialog'); sheet.setAttribute('aria-modal', 'true'); sheet.setAttribute('aria-label', 'Install SENTINEL AI');
  const card = document.createElement('div'); card.className = 'card';
  const h = document.createElement('h2'); h.textContent = 'Install SENTINEL AI';
  const p = document.createElement('p'); p.textContent = 'Add it to your home screen to open it like a normal app.';
  const ol = document.createElement('ol');
  const steps = [
    notSafari ? 'Open this page in Safari (other iPhone browsers cannot install apps).' : 'Tap the Share button at the bottom of Safari.',
    notSafari ? 'Tap the Share button.' : 'Scroll down and tap "Add to Home Screen".',
    notSafari ? 'Scroll down and tap "Add to Home Screen".' : 'Tap "Add" in the top corner.',
    notSafari ? 'Tap "Add".' : '',
  ].filter(Boolean);
  steps.forEach(t => { const li = document.createElement('li'); li.textContent = t; ol.appendChild(li); });
  const ok = document.createElement('button'); ok.className = 'ok'; ok.textContent = 'Got it';
  ok.addEventListener('click', closeSheet);
  card.append(h, p, ol, ok); sheet.appendChild(card);
  sheet.addEventListener('click', (e) => { if (e.target === sheet) closeSheet(); });
  document.body.appendChild(sheet); ok.focus();
}

async function onInstall() {
  if (deferred) {
    const ev = deferred; deferred = null;
    try { await ev.prompt(); await ev.userChoice; } catch { /* ignore */ }
    hide();
  } else if (isIOS()) openSheet();
}

function show() {
  if (box || isStandalone() || hiddenByUser()) return;
  ensureStyle();
  box = document.createElement('div'); box.id = 'sx-install';
  const go = document.createElement('button'); go.className = 'go'; go.type = 'button';
  go.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3v12"/><path d="M7 11l5 5 5-5"/><path d="M5 21h14"/></svg>';
  const label = document.createElement('span'); label.textContent = 'Install app'; go.appendChild(label);
  go.addEventListener('click', onInstall);
  const x = document.createElement('button'); x.className = 'x'; x.type = 'button'; x.textContent = '\u00d7';
  x.setAttribute('aria-label', 'Hide install button for a week');
  x.addEventListener('click', () => { try { localStorage.setItem(HIDE_KEY, String(Date.now() + 7 * 864e5)); } catch { /* ignore */ } hide(); });
  box.append(go, x); document.body.appendChild(box);
}

window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); deferred = e as BIPEvent; show(); });
window.addEventListener('appinstalled', () => { deferred = null; hide(); });
window.matchMedia('(display-mode: standalone)').addEventListener?.('change', (e) => { if (e.matches) hide(); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeSheet(); });

const start = () => { ensureStyle(); if (isIOS() && !isStandalone()) show(); };
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();

if ('serviceWorker' in navigator) {
  const reg = () => navigator.serviceWorker.register('/sw.js').catch(() => {});
  if (document.readyState === 'complete') reg(); else window.addEventListener('load', reg);
}