// עזרים משותפים לבקשות: עוגיות, IP, בדיקת מקור (CSRF), כתובת בסיס.
import { allowedHosts } from './xhostauth.js';

export function readCookie(req, name) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) {
      try { return decodeURIComponent(part.slice(i + 1).trim()); } catch { return null; }
    }
  }
  return null;
}

/** עוגיית __Host-: Secure, Path=/, בלי Domain — לא נשלחת לאף תת-דומיין אחר. */
export function setCookie(res, name, value, { maxAge, sameSite = 'Strict' } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, 'Path=/', 'Secure', 'HttpOnly', `SameSite=${sameSite}`];
  if (maxAge != null) parts.push(`Max-Age=${Math.floor(maxAge)}`);
  res.append('Set-Cookie', parts.join('; '));
}
export const clearCookie = (res, name) => setCookie(res, name, '', { maxAge: 0 });

export const clientIp = (req) => req.ip || req.socket?.remoteAddress || null;

export function baseUrl() {
  if (process.env.PUBLIC_URL) return process.env.PUBLIC_URL.replace(/\/$/, '');
  if (process.env.XHOSTD_URL) return process.env.XHOSTD_URL.replace(/\/$/, '');
  return `https://${process.env.XHOSTD_HOSTNAME || 'localhost'}`;
}

/** כל POST חייב להגיע מדף של האתר עצמו (Origin, ואם חסר — Referer). */
export function checkOrigin(req, res, next) {
  // Sec-Fetch-Site נקבע בידי הדפדפן ואי אפשר לזייף אותו מדף אחר.
  const site = req.get('sec-fetch-site');
  if (site === 'same-origin') return next();
  if (site) return res.status(403).type('text/plain; charset=utf-8').send('בקשה נדחתה (מקור לא מורשה)');
  // דפדפן ישן בלי Sec-Fetch-*: Origin, ואם חסר או null — Referer.
  const o = req.get('origin');
  const src = (o && o !== 'null' ? o : null) || req.get('referer');
  let host = null;
  try { host = src ? new URL(src).host.toLowerCase() : null; } catch { /* ignore */ }
  const ok = host && (allowedHosts().includes(host) || (process.env.NODE_ENV !== 'production' && host.startsWith('localhost')));
  if (!ok) return res.status(403).type('text/plain; charset=utf-8').send('בקשה נדחתה (מקור לא מורשה)');
  next();
}

export function parseEmails(text) {
  const list = String(text || '').toLowerCase().split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
  const bad = list.filter((e) => !/^[^\s@<>"']+@[^\s@<>"']+\.[a-z]{2,}$/.test(e) || e.length > 254);
  return { emails: [...new Set(list.filter((e) => !bad.includes(e)))], bad };
}

// מגביל קצב פשוט בזיכרון (חלון קבוע) — לשכבת הגנה נוספת מעבר למגבלות שבמסד.
const buckets = new Map();
export function rateLimited(key, max, windowMs) {
  const now = Date.now();
  const b = buckets.get(key);
  if (!b || b.reset < now) { buckets.set(key, { n: 1, reset: now + windowMs }); return false; }
  b.n += 1;
  return b.n > max;
}
setInterval(() => { const now = Date.now(); for (const [k, b] of buckets) if (b.reset < now) buckets.delete(k); }, 60_000).unref();
