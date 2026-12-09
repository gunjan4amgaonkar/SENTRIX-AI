let tip: HTMLDivElement | null = null;
let peeked: HTMLElement | null = null;
let timer = 0;
function clear() {
  peeked?.classList.remove('peek'); peeked = null;
  tip?.remove(); tip = null;
  window.clearTimeout(timer);
}
function labelOf(b: HTMLElement) {
  const own = Array.from(b.childNodes).filter(n => n.nodeType === 3).map(n => n.textContent || '').join('').trim();
  return own || (b.textContent || '').trim();
}
function show(b: HTMLElement) {
  clear(); peeked = b; b.classList.add('peek');
  const r = b.getBoundingClientRect();
  tip = document.createElement('div'); tip.className = 'nav-tip'; tip.setAttribute('role', 'status');
  const name = document.createElement('span'); name.textContent = labelOf(b);
  const hint = document.createElement('small'); hint.textContent = 'Tap again to open';
  tip.append(name, hint);
  tip.style.left = `${r.right + 12}px`; tip.style.top = `${r.top + r.height / 2}px`;
  document.body.appendChild(tip);
  timer = window.setTimeout(clear, 4000);
}
document.addEventListener('click', (e) => {
  const b = (e.target as Element | null)?.closest?.('.side .nav button') as HTMLElement | null;
  if (!b) { clear(); return; }
  if (peeked === b) { clear(); return; }
  e.stopPropagation(); e.preventDefault(); show(b);
}, true);
window.addEventListener('resize', clear);
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') clear(); });