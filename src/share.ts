// Share target: when the installed app is chosen from the phone's Share sheet (e.g. WhatsApp -> Share -> SENTINEL AI), the shared text arrives as
// ?title=&text=&url= . It is analyzed immediately, as plain text only (never rendered as markup, never made clickable).
import { actions } from './ui/store';
const q = new URLSearchParams(location.search);
const parts = ['title', 'text', 'url'].map(k => (q.get(k) || '').trim()).filter(Boolean);
if (parts.length) {
  const text = [...new Set(parts)].join('\n').slice(0, 20000);
  history.replaceState(null, '', location.pathname + location.hash);
  actions.demo(text);
}
