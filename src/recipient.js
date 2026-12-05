// צד הנמען: קישור אישי ← קוד חד-פעמי לדוא"ל ← אישור הנוסח ← הורדה.
import crypto from 'node:crypto';
import express from 'express';
import { audit, q, tx } from './db.js';
import { hmac, randomToken, safeEqualHex } from './crypto.js';
import { checkOrigin, clearCookie, clientIp, rateLimited, readCookie, setCookie } from './http.js';
import { sendAlert, sendCode } from './mail.js';
import { streamDecrypted } from './storage.js';
import { bytes, dt, esc, flash, maskEmail, page, renderConsentText, textToHtml } from './views.js';

const PENDING = '__Host-ci_link';
const SESSION = '__Host-ci_sess';
const SESSION_HOURS = 2;
const CODE_MINUTES = 10;
const MAX_ATTEMPTS = 5;

export const router = express.Router();
const form = express.urlencoded({ extended: false, limit: '20kb' });

const closed = (res, status = 404) => res.status(status).send(page('אין גישה', `<div class="card"><h1>הקישור אינו זמין</h1>
<p>ייתכן שהקישור שגוי, שפג תוקפו (קישור תקף 72 שעות), או שהגישה בוטלה. לקבלת קישור חדש יש לפנות לשולח.</p></div>`));

// נמען בתוקף: לא בוטל, והמשלוח פעיל ובתוקף.
const ACTIVE = `r.revoked_at IS NULL AND p.status='ready' AND p.expires_at > now()`;

async function recipientByToken(token) {
  if (!token || token.length < 20 || token.length > 100) return null;
  const r = await q(`SELECT r.*, p.title, p.expires_at FROM recipients r JOIN packages p ON p.id=r.package_id
                     WHERE r.token_hash=$1 AND r.token_expires_at > now() AND ${ACTIVE}`, [hmac(token)]);
  return r.rows[0] || null;
}

async function recipientBySession(req) {
  const sid = readCookie(req, SESSION);
  if (!sid) return null;
  const r = await q(`SELECT r.*, p.title, p.file_name, p.size_bytes, p.expires_at, p.id AS pid
                     FROM sessions s JOIN recipients r ON r.id=s.recipient_id JOIN packages p ON p.id=r.package_id
                     WHERE s.id_hash=$1 AND s.expires_at > now() AND ${ACTIVE}`, [hmac(sid)]);
  return r.rows[0] || null;
}

// הקישור מהמייל: שומרים את האסימון בעוגייה ומפנים לכתובת נקייה, כדי שלא יישאר בשורת הכתובת.
router.get('/r/:token', async (req, res, next) => {
  try {
    const ip = clientIp(req);
    if (rateLimited(`link:${ip}`, 30, 15 * 60e3)) return closed(res, 429);
    const rec = await recipientByToken(req.params.token);
    if (!rec) {
      if (!rateLimited(`linklog:${ip}`, 1, 60 * 60e3)) await audit('anonymous', 'link_invalid', { ip });
      return closed(res);
    }
    await audit(rec.email, 'link_opened', { packageId: rec.package_id, recipientId: rec.id, ip });
    setCookie(res, PENDING, req.params.token, { maxAge: 3600, sameSite: 'Lax' });
    res.redirect(303, '/access');
  } catch (e) { next(e); }
});

router.get('/access', async (req, res, next) => {
  try {
    if (await recipientBySession(req)) return res.redirect(303, '/package');
    const rec = await recipientByToken(readCookie(req, PENDING));
    if (!rec) return closed(res);
    const sent = req.query.sent === '1';
    const err = { bad: 'הקוד שגוי. נסו שוב.', expired: 'הקוד פג או נוצל. בקשו קוד חדש.', locked: 'יותר מדי ניסיונות. בקשו קוד חדש.', limit: 'נשלחו יותר מדי קודים. נסו שוב בעוד כרבע שעה.', frozen: 'הגישה הוקפאה זמנית בעקבות ניסיונות כושלים רבים. לבירור יש לפנות לשולח.', mail: 'שליחת הקוד נכשלה. נסו שוב מאוחר יותר.' }[req.query.e];
    res.send(page('אימות', `<div class="card narrow">
<h1>אימות זהות</h1>
${flash(err, 'err')}${sent && !err ? flash(`נשלח קוד אימות לכתובת ${maskEmail(rec.email)}`) : ''}
<p>לצורך הגישה יישלח קוד חד-פעמי לכתובת <b dir="ltr">${esc(maskEmail(rec.email))}</b>.</p>
<p class="muted small">לצורכי אבטחה ותיעוד נשמרים: כתובת הדוא"ל, השם שיוזן באישור, כתובת IP, סוג הדפדפן ומועדי הכניסה וההורדה — עד 25 חודשים. הדוא"ל נשלח באמצעות ספק דיוור חיצוני (Resend). <a href="https://www.z-g.co.il/privacy">מדיניות הפרטיות</a></p>
<form method="post" action="/access/send"><button class="${sent ? 'secondary' : 'gold'}">${sent ? 'שליחת קוד חדש' : 'שלחו לי קוד'}</button></form>
${sent ? `<form method="post" action="/access/verify" class="stack">
<label>קוד בן 6 ספרות<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required autofocus dir="ltr" class="code"></label>
<button>כניסה</button></form>` : ''}
</div>`));
  } catch (e) { next(e); }
});

// שליחה ואימות רצים בטרנזקציה עם נעילה לפי נמען (pg_advisory_xact_lock), כך שבקשות
// מקבילות לא עוקפות את המכסות: 3 קודים ל-15 דקות, 5 ניסיונות לקוד, 15 שגויים ליממה.
const lockRecipient = (c, id) => c.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`otp:${id}`]);
const DAILY_WRONG = 15;

async function dailyWrong(c, recipientId) {
  const r = await c.query(`SELECT coalesce(sum(attempts),0)::int AS n FROM otp_codes WHERE recipient_id=$1 AND created_at > greatest(now() - interval '24 hours', (SELECT coalesce(otp_reset_at, '-infinity') FROM recipients WHERE id=$1))`, [recipientId]);
  return r.rows[0].n;
}

router.post('/access/send', checkOrigin, async (req, res, next) => {
  try {
    const ip = clientIp(req);
    const rec = await recipientByToken(readCookie(req, PENDING));
    if (!rec) return closed(res);
    const meta = { packageId: rec.package_id, recipientId: rec.id, ip };
    if (rateLimited(`send:${ip}`, 10, 60 * 60e3)) return res.redirect(303, '/access?sent=1&e=limit');
    const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
    const verdict = await tx(async (c) => {
      await lockRecipient(c, rec.id);
      if (await dailyWrong(c, rec.id) >= DAILY_WRONG) return 'frozen';
      const recent = await c.query(`SELECT count(*)::int AS n FROM otp_codes WHERE recipient_id=$1 AND created_at > now() - interval '15 minutes'`, [rec.id]);
      if (recent.rows[0].n >= 3) return 'limit';
      await c.query('UPDATE otp_codes SET used_at=now() WHERE recipient_id=$1 AND used_at IS NULL', [rec.id]);
      await c.query(`INSERT INTO otp_codes(recipient_id, code_hash, expires_at, ip) VALUES ($1,$2, now() + interval '${CODE_MINUTES} minutes', $3)`,
        [rec.id, hmac(`${rec.id}:${code}`), ip]);
      return 'ok';
    });
    if (verdict !== 'ok') {
      await audit(rec.email, 'code_rate_limited', { ...meta, details: { reason: verdict } });
      return res.redirect(303, `/access?sent=1&e=${verdict}`);
    }
    try {
      await sendCode(rec.email, code);
    } catch (e) {
      console.error('sendCode failed:', e.message);
      await audit('system', 'code_send_failed', { ...meta, details: { error: e.message.slice(0, 200) } });
      return res.redirect(303, '/access?sent=1&e=mail');
    }
    await audit(rec.email, 'code_sent', meta);
    res.redirect(303, '/access?sent=1');
  } catch (e) { next(e); }
});

router.post('/access/verify', checkOrigin, form, async (req, res, next) => {
  try {
    const ip = clientIp(req);
    const rec = await recipientByToken(readCookie(req, PENDING));
    if (!rec) return closed(res);
    if (rateLimited(`verify:${ip}`, 20, 15 * 60e3)) return res.redirect(303, '/access?sent=1&e=locked');
    const code = String(req.body.code || '').replace(/\D/g, '');
    const meta = { packageId: rec.package_id, recipientId: rec.id, ip };
    // הספירה מתבצעת לפני ההשוואה ובתוך הנעילה — אין "חלון" לניחושים מקבילים.
    const result = await tx(async (c) => {
      await lockRecipient(c, rec.id);
      if (await dailyWrong(c, rec.id) >= DAILY_WRONG) return { e: 'frozen' };
      const r = await c.query(`SELECT * FROM otp_codes WHERE recipient_id=$1 AND used_at IS NULL ORDER BY created_at DESC LIMIT 1`, [rec.id]);
      const otp = r.rows[0];
      if (!otp || new Date(otp.expires_at) < new Date()) return { e: 'expired' };
      if (otp.attempts >= MAX_ATTEMPTS) return { e: 'locked' };
      if (code.length !== 6 || !safeEqualHex(otp.code_hash, hmac(`${rec.id}:${code}`))) {
        await c.query('UPDATE otp_codes SET attempts=attempts+1 WHERE id=$1', [otp.id]);
        const frozen = (await dailyWrong(c, rec.id)) >= DAILY_WRONG;
        return { e: frozen ? 'frozen' : otp.attempts + 1 >= MAX_ATTEMPTS ? 'locked' : 'bad', wrong: true, frozen };
      }
      await c.query('UPDATE otp_codes SET used_at=now() WHERE id=$1', [otp.id]);
      return { ok: true };
    });
    if (!result.ok) {
      if (result.wrong) await audit(rec.email, 'code_wrong', meta);
      if (result.frozen) {
        await audit('system', 'recipient_frozen', { ...meta, details: { reason: `${DAILY_WRONG} wrong codes in 24h` } });
        sendAlert(`הגישה של נמען הוקפאה ל-24 שעות אחרי ${DAILY_WRONG} קודים שגויים.`, rec.package_id).catch((e) => console.error('alert:', e.message));
      }
      return res.redirect(303, `/access?sent=1&e=${result.e}`);
    }
    const sid = randomToken();
    await q(`INSERT INTO sessions(id_hash, recipient_id, expires_at, ip, user_agent) VALUES ($1,$2, now() + interval '${SESSION_HOURS} hours', $3, $4)`,
      [hmac(sid), rec.id, ip, (req.get('user-agent') || '').slice(0, 300)]);
    setCookie(res, SESSION, sid, { maxAge: SESSION_HOURS * 3600 });
    clearCookie(res, PENDING);
    await audit(rec.email, 'login', meta);
    res.redirect(303, '/package');
  } catch (e) { next(e); }
});

async function currentConsent() {
  const r = await q('SELECT * FROM consent_versions ORDER BY id DESC LIMIT 1');
  return r.rows[0];
}

const consentVars = (rec) => ({
  package: rec.title,
  email: rec.email,
  date: new Intl.DateTimeFormat('he-IL', { timeZone: 'Asia/Jerusalem', dateStyle: 'long' }).format(new Date()),
});

async function acceptedCurrent(rec, consent) {
  const r = await q('SELECT * FROM acceptances WHERE recipient_id=$1 AND consent_version_id=$2 ORDER BY id DESC LIMIT 1', [rec.id, consent.id]);
  return r.rows[0] || null;
}

const requireSession = async (req, res, next) => {
  try {
    const rec = await recipientBySession(req);
    if (!rec) {
      clearCookie(res, SESSION);
      return res.status(401).send(page('נדרשת כניסה', `<div class="card"><h1>נדרשת כניסה מחדש</h1><p>פג הזמן של הכניסה או שהגישה בוטלה. יש לפתוח שוב את הקישור שנשלח בדוא"ל.</p></div>`));
    }
    req.rec = rec;
    next();
  } catch (e) { next(e); }
};

router.get('/package', requireSession, async (req, res, next) => {
  try {
    const rec = req.rec;
    const consent = await currentConsent();
    const acc = await acceptedCurrent(rec, consent);
    const head = `<h1>${esc(rec.title)}</h1><p class="muted">הגישה בתוקף עד ${dt(rec.expires_at)} · קובץ: <span dir="ltr">${esc(rec.file_name)}</span> (${bytes(rec.size_bytes)})</p>`;
    if (!acc) {
      const text = renderConsentText(consent.body, consentVars(rec));
      return res.send(page('אישור', `<div class="card">${head}
<h2>יש לאשר את הנוסח הבא לפני ההורדה</h2>
<div class="consent">${textToHtml(text)}</div>
<form method="post" action="/package/accept" class="stack">
<label>שם מלא<input name="full_name" required maxlength="120" autocomplete="name"></label>
<label class="check"><input type="checkbox" name="agree" value="1" required> ${esc(consent.checkbox)}</label>
<input type="hidden" name="v" value="${consent.id}">
<button class="gold">אישור והמשך</button></form></div>`));
    }
    res.send(page('הורדה', `<div class="card">${head}
${flash(`אישרת את הנוסח ב-${dt(acc.accepted_at)} בשם ${acc.full_name}.`)}
<p><a class="button gold" href="/package/download">הורדת הקובץ ⤓</a></p>
<p class="muted">ההורדה נרשמת ביומן. אין להעביר את הקובץ לאחרים.</p>
<form method="post" action="/logout"><button class="link">יציאה</button></form></div>`));
  } catch (e) { next(e); }
});

router.post('/package/accept', checkOrigin, requireSession, form, async (req, res, next) => {
  try {
    const rec = req.rec;
    const consent = await currentConsent();
    const name = String(req.body.full_name || '').replace(/\s+/g, ' ').trim();
    // הנוסח השתנה בין הצגת הטופס לשליחתו — מציגים מחדש את הנוסח העדכני.
    if (String(req.body.v) !== String(consent.id)) return res.redirect(303, '/package');
    if (req.body.agree !== '1' || name.length < 2 || name.length > 120) return res.redirect(303, '/package');
    const text = renderConsentText(consent.body, consentVars(rec));
    const sha = crypto.createHash('sha256').update(text).digest('hex');
    const ip = clientIp(req);
    await q(`INSERT INTO acceptances(recipient_id, consent_version_id, rendered_text, text_sha256, full_name, ip, user_agent)
             VALUES ($1,$2,$3,$4,$5,$6,$7)`, [rec.id, consent.id, text, sha, name, ip, (req.get('user-agent') || '').slice(0, 300)]);
    await audit(rec.email, 'consent_accepted', { packageId: rec.package_id, recipientId: rec.id, ip, details: { consent_version: consent.id, text_sha256: sha } });
    res.redirect(303, '/package');
  } catch (e) { next(e); }
});

router.get('/package/download', requireSession, async (req, res, next) => {
  try {
    const rec = req.rec;
    const consent = await currentConsent();
    if (!(await acceptedCurrent(rec, consent))) return res.redirect(303, '/package');
    const ip = clientIp(req);
    if (rateLimited(`dl:${rec.id}`, 10, 60 * 60e3)) return res.status(429).send(page('הגבלה', '<div class="card"><p>יותר מדי הורדות בשעה האחרונה. נסו שוב מאוחר יותר.</p></div>'));
    const p = (await q('SELECT * FROM packages WHERE id=$1', [rec.package_id])).rows[0];
    const d = await q('INSERT INTO downloads(recipient_id, ip, user_agent) VALUES ($1,$2,$3) RETURNING id', [rec.id, ip, (req.get('user-agent') || '').slice(0, 300)]);
    await audit(rec.email, 'download_started', { packageId: rec.package_id, recipientId: rec.id, ip });
    const ascii = p.file_name.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
    res.set({
      'Content-Type': 'application/zip',
      'Content-Length': String(p.size_bytes),
      'Content-Disposition': `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(p.file_name)}`,
    });
    try {
      await streamDecrypted(p, res);
      await q('UPDATE downloads SET finished_at=now(), completed=true WHERE id=$1', [d.rows[0].id]);
      await audit(rec.email, 'download_completed', { packageId: rec.package_id, recipientId: rec.id, ip });
    } catch (e) {
      await q('UPDATE downloads SET finished_at=now() WHERE id=$1', [d.rows[0].id]);
      await audit(rec.email, 'download_interrupted', { packageId: rec.package_id, recipientId: rec.id, ip, details: { error: String(e.message).slice(0, 200) } });
      if (!res.headersSent) throw e;
      res.destroy();
    }
  } catch (e) { next(e); }
});

router.post('/logout', checkOrigin, async (req, res, next) => {
  try {
    const sid = readCookie(req, SESSION);
    if (sid) await q('DELETE FROM sessions WHERE id_hash=$1', [hmac(sid)]);
    clearCookie(res, SESSION);
    res.send(page('יציאה', '<div class="card"><p>יצאת מהמערכת.</p></div>'));
  } catch (e) { next(e); }
});
