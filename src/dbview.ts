// Case database overview, Stitch style: SHARE % column, bar track, short labels. Only adds nodes and attributes; never edits React text.
export {};
let busy = false;
let raf = 0;
const SHORT: Record<string, string> = { 'campaign clusters': 'Clusters', 'shared identifiers': 'Shared IDs' };

function rowsOf(card: Element): HTMLElement[] {
  const named = Array.from(card.querySelectorAll<HTMLElement>('.cat-row'));
  if (named.length) return named;
  return Array.from(card.querySelectorAll<HTMLElement>('div')).filter(d =>
    d.children.length >= 3 && d.children.length <= 5 && /^\d+$/.test((d.children[2]?.textContent || '').trim()) && !d.closest('.db-stats'));
}
function own(el: Element) {
  return Array.from(el.childNodes).filter(n => n.nodeType === 3).map(n => n.textContent || '').join('').trim();
}
function setShort(el: HTMLElement, short: string | null) {
  if (short) { el.classList.add('sx-short'); if (el.getAttribute('data-short') !== short) el.setAttribute('data-short', short); }
  else { el.classList.remove('sx-short'); el.removeAttribute('data-short'); }
}

function enhance() {
  busy = true;
  try {
    document.querySelectorAll('.db-stats').forEach(stats => {
      const card = stats.closest('.card');
      if (!card) return;
      card.classList.add('sx-db');
      stats.querySelectorAll<HTMLElement>('.tag').forEach(t => setShort(t, SHORT[own(t).toLowerCase()] || null));
      stats.querySelectorAll<HTMLElement>('.pill').forEach(p => { const t = own(p); setShort(p, /medium/i.test(t) ? t.replace(/medium/i, 'MED') : null); });
      const rows = rowsOf(card);
      const counts = rows.map(r => Number(((r.querySelector('.cat-num') || r.children[2])?.textContent || '').trim()) || 0);
      const total = counts.reduce((a, b) => a + b, 0);
      rows.forEach((r, i) => {
        r.classList.add('sx-row');
        let tr = r.querySelector<HTMLElement>(':scope > .sx-track');
        if (!tr) { tr = document.createElement('span'); tr.className = 'sx-track'; r.appendChild(tr); }
        let s = r.querySelector<HTMLElement>(':scope > .sx-share');
        if (!s) { s = document.createElement('span'); s.className = 'sx-share'; r.appendChild(s); }
        s.textContent = total ? `${Math.round((counts[i] / total) * 100)}%` : '';
      });
      if (rows.length) {
        const head = Array.from(card.querySelectorAll<HTMLElement>('.tag')).find(t => /incidents by scam/i.test(t.textContent || ''));
        if (head && !head.querySelector('.sx-colhead')) {
          head.classList.add('sx-cathead');
          const c = document.createElement('span'); c.className = 'sx-colhead'; c.textContent = 'Count \u00b7 Share';
          head.appendChild(c);
        }
      }
    });
  } catch { /* never break the app */ }
  busy = false;
}

const watch = () => new MutationObserver(function (this: MutationObserver) {
  if (busy) return;
  cancelAnimationFrame(raf);
  raf = requestAnimationFrame(() => { this.disconnect(); enhance(); this.observe(document.body, { childList: true, subtree: true, characterData: true }); });
});
const start = () => { enhance(); watch().observe(document.body, { childList: true, subtree: true, characterData: true }); };
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();