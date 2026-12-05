// תבניות HTML בצד השרת. כל ערך דינמי עובר esc(); אין סקריפטים מוטמעים (CSP מחמיר).
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const fmt = new Intl.DateTimeFormat('he-IL', { timeZone: 'Asia/Jerusalem', dateStyle: 'short', timeStyle: 'short' });
export const dt = (d) => (d ? fmt.format(new Date(d)) : '—');

export function bytes(n) {
  if (n == null) return '—';
  const u = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  let v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i ? 1 : 0)} ${u[i]}`;
}

export function maskEmail(email) {
  const [user, domain] = String(email).split('@');
  const keep = user.length <= 2 ? 1 : 2;
  return `${user.slice(0, keep)}${'•'.repeat(Math.max(2, user.length - keep))}@${domain}`;
}

const SITE = 'https://www.z-g.co.il';
const NAV = [['/admin', 'משלוחים'], ['/admin/new', 'משלוח חדש'], ['/admin/consent', 'נוסח האישור'], ['/admin/audit', 'יומן']];

export function page(title, body, { admin = null, script = false, path = '' } = {}) {
  const nav = admin
    ? `<nav aria-label="ניהול">${NAV.map(([h, t]) => `<a href="${h}"${path === h ? ' class="on" aria-current="page"' : ''}>${t}</a>`).join('')}<span class="who">${esc(admin)}</span></nav>`
    : '';
  return `<!doctype html>
<html dir="rtl" lang="he"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>${esc(title)} · זומר</title>
<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
<link rel="preload" href="/static/fonts/heebo-hebrew-wght-normal.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="/static/app.css">
${script ? '<script src="/static/app.js" defer></script>' : ''}
</head><body>
<a class="skip" href="#main">דילוג לתוכן</a>
<header class="top"><div class="wrap">
  <a class="logo" href="${SITE}" rel="noopener"><b>זומר</b><i aria-hidden="true">|</i><span>משפט · טכנולוגיה · מידע</span></a>
  ${nav}
</div></header>
<div class="band"><div class="wrap"><span class="rule" aria-hidden="true"></span><div class="title">העברת חומרים מאובטחת</div>
<p>${admin ? 'ממשק ניהול' : 'גישה אישית ומוצפנת לחומרים שנשלחו אליך'}</p></div></div>
<main class="wrap" id="main" tabindex="-1">${body}</main>
<footer class="foot"><div class="wrap">
  <span><span class="lock" aria-hidden="true">🔒</span> הקבצים מוצפנים, והגישה אישית ומתועדת</span>
  <nav class="links" aria-label="קישורים כלליים"><a href="/privacy">פרטיות ואבטחת מידע</a><a href="/accessibility">הצהרת נגישות</a><a href="${SITE}">z-g.co.il</a><a href="mailto:Office@z-g.co.il">Office@z-g.co.il</a></nav>
</div></footer>
</body></html>`;
}

export const flash = (msg, kind = 'ok') => (msg ? `<div class="flash ${kind}" role="${kind === 'err' ? 'alert' : 'status'}">${esc(msg)}</div>` : '');

/** מציב ערכים בנוסח האישור ומחזיר טקסט גלוי (נשמר כפי שהוא ברשומת האישור). */
export function renderConsentText(body, vars) {
  return String(body).replace(/\{\{(\w+)\}\}/g, (m, k) => (Object.hasOwn(vars, k) ? String(vars[k]) : m));
}

export const textToHtml = (text) => String(text).split(/\n{2,}/).map((p) => `<p>${esc(p).replace(/\n/g, '<br>')}</p>`).join('');

export const STATUS = {
  uploading: 'בהעלאה', ready: 'פעיל', revoked: 'בוטל', expired: 'פג תוקף', deleted: 'נמחק', failed: 'נכשל',
};
