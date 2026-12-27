// Install (PWA): a permanent "Install app" button lives in the app header (see App.tsx). Chrome/Edge/Android show the real install prompt;
// iPhone/iPad and other browsers get a short "how to install" sheet. The button hides itself only once the app is installed.
import { useSyncExternalStore } from 'react';
interface BIPEvent extends Event { prompt(): Promise<void>; userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>; }

let deferred: BIPEvent | null = null;
let sheet: HTMLDivElement | null = null;
let installed = false;
const subs = new Set<() => void>();
const notify = () => subs.forEach(f => f());

// inside the Android Auto-Guard app's WebView there is nothing to install
export const inGuardApp = /SentinelGuard\//.test(navigator.userAgent);
const isStandalone = () => inGuardApp || window.matchMedia('(display-mode: standalone)').matches || (navigator as any).standalone === true;
const isIOS = () => /iphone|ipad|ipod/i.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
installed = isStandalone();

const STYLE_TEXT = `
#sx-sheet{position:fixed;inset:0;z-index:70;display:grid;place-items:center;padding:16px;background:rgba(6,6,28,.7);backdrop-filter:blur(3px)}
#sx-sheet .card{width:min(380px,100%);background:#1d1d52;border:1px solid rgba(150,150,245,.3);border-radius:16px;padding:20px;color:#f1f1ff;font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;box-shadow:0 30px 60px -20px #000}
#sx-sheet h2{margin:0 0 4px;font-size:18px}
#sx-sheet p{margin:0 0 12px;color:#a3a5d6}
#sx-sheet ol{margin:0 0 16px;padding-left:20px}
#sx-sheet li{margin:6px 0}
#sx-sheet .ok{width:100%;padding:11px;border:0;border-radius:10px;cursor:pointer;color:#fff;font:600 14px system-ui,sans-serif;background:linear-gradient(135deg,#5b6cff,#8a6bff)}
@keyframes sxIn{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
`;

function ensureStyle() {
  if (document.getElementById('sx-install-css')) return;
  const s = document.createElement('style'); s.id = 'sx-install-css'; s.textContent = STYLE_TEXT; document.head.appendChild(s);
}
function closeSheet() { sheet?.remove(); sheet = null; }

function openSheet() {
  closeSheet(); ensureStyle();
  const ios = isIOS(); const notSafari = /crios|fxios|edgios/i.test(navigator.userAgent);
  sheet = document.createElement('div'); sheet.id = 'sx-sheet';
  sheet.setAttribute('role', 'dialog'); sheet.setAttribute('aria-modal', 'true'); sheet.setAttribute('aria-label', 'Install SENTINEL AI');
  const card = document.createElement('div'); card.className = 'card';
  const h = document.createElement('h2'); h.textContent = 'Install SENTINEL AI';
  const p = document.createElement('p'); p.textContent = 'Add it to your device to open it like a normal app and to use Share from WhatsApp.';
  const ol = document.createElement('ol');
  const steps = ios ? [
    notSafari ? 'Open this page in Safari (other iPhone browsers cannot install apps).' : 'Tap the Share button at the bottom of Safari.',
    notSafari ? 'Tap the Share button.' : 'Scroll down and tap "Add to Home Screen".',
    notSafari ? 'Scroll down and tap "Add to Home Screen".' : 'Tap "Add" in the top corner.',
    notSafari ? 'Tap "Add".' : '',
  ] : [
    'Use Chrome or Edge (Firefox does not support installing web apps).',
    'Android: open the browser menu and tap "Install app" or "Add to Home screen".',
    'Laptop: click the install icon at the right end of the address bar.',
  ];
  steps.filter(Boolean).forEach(t => { const li = document.createElement('li'); li.textContent = t; ol.appendChild(li); });
  const ok = document.createElement('button'); ok.className = 'ok'; ok.textContent = 'Got it';
  ok.addEventListener('click', closeSheet);
  card.append(h, p, ol, ok); sheet.appendChild(card);
  sheet.addEventListener('click', (e) => { if (e.target === sheet) closeSheet(); });
  document.body.appendChild(sheet); ok.focus();
}

export async function installApp() {
  if (deferred) {
    const ev = deferred; deferred = null; notify();
    try { await ev.prompt(); await ev.userChoice; } catch { /* ignore */ }
  } else openSheet();
}
export const useInstalled = () => useSyncExternalStore(f => { subs.add(f); return () => { subs.delete(f); }; }, () => installed);

window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); deferred = e as BIPEvent; notify(); });
window.addEventListener('appinstalled', () => { deferred = null; installed = true; notify(); });
window.matchMedia('(display-mode: standalone)').addEventListener?.('change', (e) => { installed = inGuardApp || e.matches; notify(); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeSheet(); });

if ('serviceWorker' in navigator) {
  const reg = () => navigator.serviceWorker.register('/sw.js').catch(() => {});
  if (document.readyState === 'complete') reg(); else window.addEventListener('load', reg);
}
