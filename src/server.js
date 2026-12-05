import { fileURLToPath } from 'node:url';
import express from 'express';
import { audit, migrate, q } from './db.js';
import { abortStaleMultipart, deleteObject } from './storage.js';
import { router as adminRouter } from './admin.js';
import { router as recipientRouter } from './recipient.js';
import { router as infoRouter } from './info.js';
import { page } from './views.js';

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
// אין צורך באובייקטים מקוננים ב-query string; המפענח הפשוט חוסם מתקפות על qs.
app.set('query parser', 'simple');

// כותרות אבטחה לכל תגובה. אין משאבים חיצוניים, אין סקריפטים מוטמעים, אין מסגור.
app.use((req, res, next) => {
  res.set({
    'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; connect-src 'self'",
    'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'X-Robots-Tag': 'noindex, nofollow',
  });
  if (!req.path.startsWith('/static/')) res.set('Cache-Control', 'no-store');
  next();
});

// כשמוגדרת כתובת ציבורית (PUBLIC_URL), כל כניסה דרך כתובת אחרת (למשל *.xhostd.app)
// מופנית אליה — כדי שהעוגיות והכניסה יהיו תמיד על אותו דומיין.
app.use((req, res, next) => {
  const pub = process.env.PUBLIC_URL;
  if (!pub || req.path === '/healthz' || req.path.startsWith('/xhost-auth/')) return next();
  const host = new URL(pub).host.toLowerCase();
  if (req.hostname.toLowerCase() === host) return next();
  if (req.method !== 'GET' && req.method !== 'HEAD') return res.status(421).send('Misdirected');
  res.redirect(308, `${pub.replace(/\/$/, '')}${req.originalUrl}`);
});

app.use('/static', express.static(fileURLToPath(new URL('../public', import.meta.url)), { maxAge: '1h', index: false }));

app.get('/robots.txt', (_req, res) => res.type('text/plain').send('User-agent: *\nDisallow: /\n'));
app.get('/healthz', (_req, res) => res.json({ ok: true }));
app.get('/', (_req, res) => res.send(page('העברת חומרים מאובטחת', `<div class="card narrow"><h1>העברת חומרים מאובטחת</h1>
<p>הגישה לאתר היא באמצעות קישור אישי שנשלח בדוא"ל בלבד.</p></div>`)));

app.use(infoRouter);
app.use(recipientRouter);
app.use('/admin', adminRouter);

app.use((_req, res) => res.status(404).send(page('לא נמצא', '<div class="card"><p>הדף לא נמצא.</p></div>')));
// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  console.error(err);
  if (!res.headersSent) res.status(500).send(page('שגיאה', '<div class="card"><p>אירעה שגיאה. נסו שוב מאוחר יותר.</p></div>'));
});

// ניקוי ושמירת מידע (רץ כל 30 דקות):
// 1. משלוח שפג תוקפו — הקובץ המוצפן נמחק, וההערה הפנימית מתאפסת.
// 2. העלאה שנתקעה או נכשלה לפני יותר מ-12 שעות, וחלקי multipart יתומים באחסון — שאריות באחסון נמחקות.
// 3. תקופת שמירה: 25 חודשים אחרי תפוגת המשלוח נמחקים הנמענים, האישורים, ההורדות
//    ונתוני המשלוח; רשומות יומן ישנות מ-25 חודשים נמחקות (התקנות: לפחות 24).
async function cleanup() {
  const run = async (label, fn) => { try { await fn(); } catch (e) { console.error(`cleanup ${label}:`, e.message); } };
  const exp = await q(`SELECT id, s3_key FROM packages WHERE status IN ('ready','revoked') AND expires_at < now()`).catch(() => ({ rows: [] }));
  for (const p of exp.rows) {
    await run(`expire ${p.id}`, async () => {
      await deleteObject(p.s3_key);
      await q(`UPDATE packages SET status='expired', deleted_at=now(), wrapped_key=NULL, note=NULL WHERE id=$1`, [p.id]);
      await audit('system', 'package_expired_deleted', { packageId: p.id });
    });
  }
  const stuck = await q(`SELECT id, s3_key FROM packages WHERE status IN ('uploading','failed') AND deleted_at IS NULL AND created_at < now() - interval '12 hours'`).catch(() => ({ rows: [] }));
  for (const p of stuck.rows) {
    await run(`stuck ${p.id}`, async () => {
      await deleteObject(p.s3_key || `pkg/${p.id}`);
      await q(`UPDATE packages SET status='failed', deleted_at=now(), wrapped_key=NULL WHERE id=$1`, [p.id]);
    });
  }
  await run('retention', async () => {
    const old = `SELECT id FROM packages WHERE deleted_at IS NOT NULL AND greatest(expires_at, deleted_at) < now() - interval '25 months'`;
    const rec = `SELECT id FROM recipients WHERE package_id IN (${old})`;
    await q(`DELETE FROM downloads WHERE recipient_id IN (${rec})`);
    await q(`DELETE FROM acceptances WHERE recipient_id IN (${rec})`);
    await q(`DELETE FROM sessions WHERE recipient_id IN (${rec})`);
    await q(`DELETE FROM otp_codes WHERE recipient_id IN (${rec})`);
    await q(`DELETE FROM recipients WHERE package_id IN (${old})`);
    await q(`DELETE FROM packages WHERE id IN (${old})`);
    await q(`DELETE FROM audit_log WHERE at < now() - interval '25 months'`);
  });
  await run('multipart', async () => {
    const n = await abortStaleMultipart(12);
    if (n) await audit('system', 'multipart_aborted', { details: { count: n } });
  });
  await run('sessions', () => q(`DELETE FROM sessions WHERE expires_at < now() - interval '1 day'`));
  await run('otp', () => q(`DELETE FROM otp_codes WHERE created_at < now() - interval '7 days'`));
}

await migrate();
const port = Number(process.env.XHOSTD_HTTP_PORT || process.env.PORT || 8080);
app.listen(port, '0.0.0.0', () => console.log(`case-info listening on ${port}`));
cleanup();
setInterval(cleanup, 30 * 60e3).unref();
