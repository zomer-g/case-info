// צד המנהל. זיהוי: הכניסה המובנית של xhostd; הרשאה: רק כתובות שב-ADMIN_EMAILS.
import express from 'express';
import Busboy from 'busboy';
import { audit, q } from './db.js';
import { hmac, randomToken } from './crypto.js';
import { baseUrl, checkOrigin, clientIp, parseEmails, rateLimited, readCookie } from './http.js';
import { mailConfigured, sendAlert, sendInvite } from './mail.js';
import { deleteObject, putEncrypted, UserError } from './storage.js';
import { COOKIE, loginUrl, logoutUrl, verifyToken } from './xhostauth.js';

// כניסת מנהל תקפה לכל היותר ADMIN_SESSION_HOURS (ברירת מחדל 12); אחר כך יציאה וכניסה מחדש.
const ADMIN_SESSION_HOURS = Math.min(24 * 7, Math.max(1, Number(process.env.ADMIN_SESSION_HOURS) || 12));
let warnedNoIat = false;
import { bytes, dt, esc, flash, page, STATUS, textToHtml } from './views.js';

export const router = express.Router();
const form = express.urlencoded({ extended: false, limit: '200kb' });
const MAX_BYTES = Number(process.env.MAX_UPLOAD_MB || 4096) * 1024 * 1024;
const MAX_RECIPIENTS = 50;

const admins = () => (process.env.ADMIN_EMAILS || '').toLowerCase().split(/[\s,;]+/).filter(Boolean);
// הודעות שגיאה עוברות בזיכרון השרת לפי מזהה אקראי, לא בכתובת — כך אי אפשר לשתול
// טקסט שרירותי בממשק הניהול דרך קישור.
const flashes = new Map();
function flashId(msg) {
  const id = randomToken(9);
  flashes.set(id, { msg: String(msg).slice(0, 1000), exp: Date.now() + 5 * 60e3 });
  return id;
}
function takeFlash(id) {
  const f = id && flashes.get(String(id));
  if (!f) return null;
  flashes.delete(String(id));
  return f.exp > Date.now() ? f.msg : null;
}
setInterval(() => { const now = Date.now(); for (const [k, f] of flashes) if (f.exp < now) flashes.delete(k); }, 60e3).unref();

const alert = (text, packageId) => sendAlert(text, packageId).catch((e) => console.error('alert:', e.message));

const uuidOk = (s) => /^[0-9a-f-]{36}$/i.test(String(s));

router.use(async (req, res, next) => {
  try {
    const id = await verifyToken(readCookie(req, COOKIE), req.hostname);
    if (!id) return res.redirect(303, loginUrl(req.originalUrl.startsWith('/admin') && req.method === 'GET' ? req.originalUrl : '/admin'));
    if (id.issuedAt && Date.now() / 1000 - id.issuedAt > ADMIN_SESSION_HOURS * 3600) {
      const back = req.method === 'GET' && req.originalUrl.startsWith('/admin') ? req.originalUrl : '/admin';
      return res.redirect(303, logoutUrl(back)); // אחרי היציאה /admin מפנה שוב לכניסה
    }
    if (!id.issuedAt && !warnedNoIat) { warnedNoIat = true; console.warn('xhostd token has no iat/auth_time — admin re-login window not enforced'); }
    if (!admins().includes(id.email)) {
      if (!rateLimited(`denied:${id.email}`, 1, 60 * 60e3)) await audit(id.email, 'admin_denied', { ip: clientIp(req), details: { path: req.path } });
      return res.status(403).send(page('אין הרשאה', `<div class="card"><h1>אין הרשאה</h1><p>החשבון ${esc(id.email)} אינו מורשה.</p><p><a href="${logoutUrl('/')}">החלפת חשבון</a></p></div>`));
    }
    req.admin = id.email;
    res.locals.render = (title, body, opts = {}) => res.send(page(title, body, { admin: id.email, script: true, path: req.baseUrl + (req.path === '/' ? '' : req.path), ...opts }));
    next();
  } catch (e) { next(e); }
});

router.use((req, res, next) => (req.method === 'POST' ? checkOrigin(req, res, next) : next()));

const meta = (req, extra = {}) => ({ ip: clientIp(req), ...extra });

// יוצר אסימון חדש לנמען (מבטל את הקודם) ומחזיר את הקישור ומועד התפוגה שלו. האסימון הגלוי לא נשמר.
// הקישור פג אחרי LINK_HOURS (ברירת מחדל 72) או בתפוגת המשלוח — המוקדם מביניהם.
const LINK_HOURS = Math.min(24 * 365, Math.max(1, Number(process.env.LINK_HOURS) || 72));
async function rotateLink(recipientId) {
  const token = randomToken();
  // קישור חדש מבטל את הקודם ומאפס את מונה הקודים השגויים (הקפאה שנגרמה ממי שהחזיק בקישור הישן).
  const r = await q(`UPDATE recipients r SET token_hash=$1, otp_reset_at=now(),
                       token_expires_at = least(now() + make_interval(hours => $3), p.expires_at)
                     FROM packages p WHERE p.id=r.package_id AND r.id=$2 RETURNING r.token_expires_at`,
    [hmac(token), recipientId, LINK_HOURS]);
  return { link: `${baseUrl()}/r/${token}`, expiresAt: r.rows[0].token_expires_at };
}

async function invite(req, rec, pkg) {
  const { link, expiresAt } = await rotateLink(rec.id);
  await sendInvite(rec.email, link, dt(expiresAt));
  await q('UPDATE recipients SET last_invite_at=now() WHERE id=$1', [rec.id]);
  await audit(req.admin, 'invite_sent', meta(req, { packageId: pkg.id, recipientId: rec.id, details: { email: rec.email } }));
}

async function addRecipients(req, pkg, emails, send) {
  const errors = [];
  for (const email of emails) {
    const r = await q(`INSERT INTO recipients(package_id, email) VALUES ($1,$2)
                       ON CONFLICT (package_id, email) DO UPDATE SET revoked_at=NULL RETURNING *`, [pkg.id, email]);
    await audit(req.admin, 'recipient_added', meta(req, { packageId: pkg.id, recipientId: r.rows[0].id, details: { email } }));
    if (send) {
      try { await invite(req, r.rows[0], pkg); } catch (e) { errors.push(`${email}: ${e.message}`); }
    }
  }
  return errors;
}

// ---------- רשימת משלוחים ----------
router.get('/', async (req, res, next) => {
  try {
    const r = await q(`SELECT p.*,
        (SELECT count(*) FROM recipients r WHERE r.package_id=p.id AND r.revoked_at IS NULL)::int AS n_rec,
        (SELECT count(DISTINCT a.recipient_id) FROM acceptances a JOIN recipients r ON r.id=a.recipient_id WHERE r.package_id=p.id)::int AS n_acc,
        (SELECT count(DISTINCT d.recipient_id) FROM downloads d JOIN recipients r ON r.id=d.recipient_id WHERE r.package_id=p.id AND d.completed)::int AS n_dl
      FROM packages p ORDER BY p.created_at DESC LIMIT 200`);
    const rows = r.rows.map((p) => `<tr>
<td><a href="/admin/p/${p.id}">${esc(p.title)}</a></td><td><span class="pill ${p.status}">${STATUS[p.status] || p.status}</span></td>
<td>${p.n_rec}</td><td>${p.n_acc}</td><td>${p.n_dl}</td><td>${dt(p.created_at)}</td><td>${dt(p.expires_at)}</td></tr>`).join('');
    res.locals.render('משלוחים', `${mailConfigured() ? '' : flash('שליחת הדואר עדיין לא הוגדרה (RESEND_API_KEY / MAIL_FROM). נמענים לא יוכלו לקבל קוד כניסה.', 'err')}
<div class="row"><h1>משלוחים</h1><a class="button gold" href="/admin/new">משלוח חדש</a></div>
<table><thead><tr><th>כותרת</th><th>מצב</th><th>נמענים</th><th>אישרו</th><th>הורידו</th><th>נוצר</th><th>תפוגה</th></tr></thead>
<tbody>${rows || '<tr><td colspan="7" class="muted">אין משלוחים עדיין</td></tr>'}</tbody></table>`);
  } catch (e) { next(e); }
});

// ---------- משלוח חדש ----------
router.get('/new', (req, res) => {
  res.locals.render('משלוח חדש', `<h1>משלוח חדש</h1>
<form id="upload" class="card stack" method="post" action="/admin/new" enctype="multipart/form-data">
<label>כותרת (מוצגת לנמענים)<input name="title" required maxlength="200"></label>
<label>הערה פנימית (לא מוצגת לנמענים)<textarea name="note" rows="2" maxlength="2000"></textarea></label>
<label>תוקף בימים<input name="days" type="number" min="1" max="365" value="14" required></label>
<label>נמענים — כתובת דוא"ל בכל שורה<textarea name="emails" rows="4" dir="ltr" required></textarea></label>
<label class="check"><input type="checkbox" name="send" value="1" checked> לשלוח הזמנות בדוא"ל מיד</label>
<label>קובץ ZIP (עד ${Math.round(MAX_BYTES / 1024 / 1024)} MB)<input name="file" type="file" accept=".zip,application/zip" required></label>
<button class="gold">הצפנה והעלאה</button>
<progress hidden max="100" value="0" aria-label="התקדמות ההעלאה"></progress><div class="status muted" role="status" aria-live="polite"></div>
</form>`);
});

router.post('/new', (req, res, next) => {
  let bb;
  try {
    bb = Busboy({ headers: req.headers, limits: { files: 1, fileSize: MAX_BYTES, fields: 10, fieldSize: 100_000 } });
  } catch { return res.status(400).json({ error: 'בקשה לא תקינה' }); }
  const fields = {};
  let work = null;
  const fail = (status, error) => { if (!res.headersSent) res.status(status).json({ error }); };
  bb.on('field', (n, v) => { fields[n] = v; });
  bb.on('file', (_name, file, info) => {
    work = (async () => {
      const title = String(fields.title || '').trim().slice(0, 200);
      const days = Math.min(365, Math.max(1, parseInt(fields.days, 10) || 14));
      const { emails, bad } = parseEmails(fields.emails);
      const fileName = String(info.filename || 'file.zip').replace(/[/\\\0]/g, '_').slice(0, 200);
      if (!title) throw new UserError('חסרה כותרת');
      if (bad.length) throw new UserError(`כתובות לא תקינות: ${bad.join(', ')}`);
      if (!emails.length) throw new UserError('לא הוזנו נמענים');
      if (emails.length > MAX_RECIPIENTS) throw new UserError(`עד ${MAX_RECIPIENTS} נמענים למשלוח`);
      if (!/\.zip$/i.test(fileName)) throw new UserError('יש להעלות קובץ ZIP');
      const p = (await q(`INSERT INTO packages(title, note, file_name, expires_at, created_by)
                          VALUES ($1,$2,$3, now() + make_interval(days => $4), $5) RETURNING *`,
        [title, String(fields.note || '').slice(0, 2000) || null, fileName, days, req.admin])).rows[0];
      const key = `pkg/${p.id}`;
      try {
        const out = await putEncrypted(key, file, p.id);
        if (file.truncated) { await deleteObject(key); throw new UserError('הקובץ חורג מהגודל המותר'); }
        const fin = await q(`UPDATE packages SET status='ready', s3_key=$2, wrapped_key=$3, size_bytes=$4, sha256=$5 WHERE id=$1 AND status='uploading' AND deleted_at IS NULL`,
          [p.id, key, out.wrappedKey, out.size, out.sha256]);
        // המשלוח סומן כנכשל/נמחק בזמן ההעלאה (ניקוי או מחיקה) — לא מחיים אותו; מוחקים את הקובץ.
        if (!fin.rowCount) { await deleteObject(key); throw new UserError('ההעלאה בוטלה בזמן שהתבצעה'); }
        await audit(req.admin, 'package_created', meta(req, { packageId: p.id, details: { title, file_name: fileName, size: out.size, sha256: out.sha256, days } }));
      } catch (e) {
        await q(`UPDATE packages SET status='failed' WHERE id=$1`, [p.id]);
        throw e;
      }
      const errors = await addRecipients(req, { ...p, status: 'ready' }, emails, fields.send === '1');
      return { id: p.id, errors };
    })().catch((e) => { file.resume(); throw e; });
    work.catch(() => {}); // נאסף ב-close; מונע unhandledRejection בזמן ההמתנה
  });
  bb.on('close', async () => {
    if (!work) return fail(400, 'לא צורף קובץ');
    try {
      const r = await work;
      res.json({ ok: true, redirect: `/admin/p/${r.id}${r.errors.length ? '?f=' + flashId(r.errors.join(' | ')) : '?m=created'}` });
    } catch (e) {
      if (e instanceof UserError) return fail(400, e.message);
      console.error('upload failed:', e);
      fail(500, 'ההעלאה נכשלה');
    }
  });
  bb.on('error', (e) => { console.error('busboy:', e.message); fail(400, 'ההעלאה נקטעה'); });
  // החיבור נקטע באמצע ההעלאה — מפרקים את busboy כדי שהזרם, ההעלאה ל-S3 וההבטחות לא ייתקעו.
  req.on('close', () => { if (!req.complete) bb.destroy(new Error('upload aborted')); });
  req.pipe(bb);
});

// ---------- דף משלוח ----------
async function loadPkg(req, res) {
  if (!uuidOk(req.params.id)) { res.status(404).send('לא נמצא'); return null; }
  const p = (await q('SELECT * FROM packages WHERE id=$1', [req.params.id])).rows[0];
  if (!p) res.status(404).send('לא נמצא');
  return p || null;
}

const MSG = { created: 'המשלוח נוצר', invited: 'ההזמנה נשלחה', revoked: 'הגישה בוטלה', added: 'הנמענים נוספו', extended: 'התוקף עודכן', pkg_revoked: 'המשלוח בוטל', deleted: 'הקובץ נמחק' };

router.get('/p/:id', async (req, res, next) => {
  try {
    const p = await loadPkg(req, res);
    if (!p) return;
    const recs = (await q(`SELECT r.*,
        (SELECT max(s.created_at) FROM sessions s WHERE s.recipient_id=r.id) AS last_login,
        (SELECT row_to_json(a) FROM (SELECT full_name, accepted_at, consent_version_id FROM acceptances WHERE recipient_id=r.id ORDER BY id DESC LIMIT 1) a) AS acc,
        (SELECT count(*) FROM downloads d WHERE d.recipient_id=r.id AND d.completed)::int AS n_dl,
        (SELECT max(finished_at) FROM downloads d WHERE d.recipient_id=r.id AND d.completed) AS last_dl
      FROM recipients r WHERE r.package_id=$1 ORDER BY r.created_at`, [p.id])).rows;
    // תקנה 10: גם צפייה ברשומות מתועדת (פעם בשעה לכל מנהל ומשלוח, כדי לא להציף את היומן).
    if (!rateLimited(`view:${req.admin}:${p.id}`, 1, 60 * 60e3)) await audit(req.admin, 'admin_view_package', meta(req, { packageId: p.id }));
    const log = (await q('SELECT * FROM audit_log WHERE package_id=$1 ORDER BY id DESC LIMIT 200', [p.id])).rows;
    const active = p.status === 'ready' && new Date(p.expires_at) > new Date();
    const rrows = recs.map((r) => `<tr class="${r.revoked_at ? 'dim' : ''}">
<td dir="ltr">${esc(r.email)}</td>
<td>${r.revoked_at ? 'בוטל' : r.last_invite_at ? `הוזמן ${dt(r.last_invite_at)}` : 'לא הוזמן'}${!r.revoked_at && r.token_expires_at ? `<br><span class="muted small">${new Date(r.token_expires_at) > new Date() ? 'הקישור בתוקף עד' : 'הקישור פג ב-'} ${dt(r.token_expires_at)}</span>` : ''}</td>
<td>${dt(r.last_login)}</td>
<td>${r.acc ? `${esc(r.acc.full_name)}<br><span class="muted">${dt(r.acc.accepted_at)} · נוסח ${r.acc.consent_version_id}</span>` : '—'}</td>
<td>${r.n_dl ? `${r.n_dl} · ${dt(r.last_dl)}` : '—'}</td>
<td class="actions">${active && !r.revoked_at ? `
<form method="post" action="/admin/r/${r.id}/invite"><button class="small">שליחת הזמנה${r.last_invite_at ? ' מחדש' : ''}</button></form>
<form method="post" action="/admin/r/${r.id}/link"><button class="small secondary" data-confirm="ייווצר קישור חדש והקישור הקודם יבוטל. להמשיך?">קישור להעתקה</button></form>
<form method="post" action="/admin/r/${r.id}/revoke"><button class="small danger" data-confirm="לבטל את הגישה של ${esc(r.email)}?">ביטול גישה</button></form>` : ''}</td></tr>`).join('');
    const lrows = log.map((l) => `<tr><td>${dt(l.at)}</td><td dir="ltr">${esc(l.actor)}</td><td>${esc(l.action)}</td><td dir="ltr" class="muted">${esc(l.ip || '')}</td><td class="muted small">${l.details ? esc(JSON.stringify(l.details)) : ''}</td></tr>`).join('');
    res.locals.render(p.title, `${flash(MSG[req.query.m])}${flash(takeFlash(req.query.f), 'err')}
<div class="row"><h1>${esc(p.title)}</h1><span class="pill ${p.status}">${STATUS[p.status] || p.status}</span></div>
<div class="card grid">
<div><b>קובץ</b><br><span dir="ltr">${esc(p.file_name)}</span> · ${bytes(p.size_bytes)}</div>
<div><b>SHA-256</b><br><code class="small">${esc(p.sha256 || '—')}</code></div>
<div><b>נוצר</b><br>${dt(p.created_at)} · ${esc(p.created_by)}</div>
<div><b>תפוגה</b><br>${dt(p.expires_at)}</div>
${p.note ? `<div class="full"><b>הערה פנימית</b><br>${esc(p.note)}</div>` : ''}
</div>
${p.status === 'ready' ? `<div class="row gap">
<form method="post" action="/admin/p/${p.id}/extend" class="inline"><input name="days" type="number" min="1" max="365" value="14"> <button class="secondary">קביעת תוקף: ימים מהיום</button></form>
<form method="post" action="/admin/p/${p.id}/revoke"><button class="danger" data-confirm="לבטל את המשלוח לכל הנמענים?">ביטול המשלוח</button></form>
</div>` : ''}
${['ready', 'revoked', 'expired', 'failed'].includes(p.status) ? `<form method="post" action="/admin/p/${p.id}/delete"><button class="danger small" data-confirm="למחוק לצמיתות את הקובץ המוצפן? לא ניתן לשחזר. רשומות האישור והיומן יישמרו.">מחיקת הקובץ לצמיתות</button></form>` : ''}
<h2>נמענים</h2>
<table><thead><tr><th>דוא"ל</th><th>הזמנה</th><th>כניסה אחרונה</th><th>אישור הנוסח</th><th>הורדות</th><th><span class="sr-only">פעולות</span></th></tr></thead><tbody>${rrows}</tbody></table>
${active ? `<form method="post" action="/admin/p/${p.id}/recipients" class="card stack">
<label>הוספת נמענים — כתובת בכל שורה<textarea name="emails" rows="3" dir="ltr" required></textarea></label>
<label class="check"><input type="checkbox" name="send" value="1" checked> לשלוח הזמנות מיד</label>
<button class="secondary">הוספה</button></form>` : ''}
<h2>יומן המשלוח</h2>
<table class="log"><thead><tr><th>מתי</th><th>מי</th><th>פעולה</th><th>IP</th><th>פרטים</th></tr></thead><tbody>${lrows}</tbody></table>`);
  } catch (e) { next(e); }
});

router.post('/p/:id/recipients', form, async (req, res, next) => {
  try {
    const p = await loadPkg(req, res);
    if (!p) return;
    if (p.status !== 'ready') return res.redirect(303, `/admin/p/${p.id}?f=${flashId('המשלוח אינו פעיל')}`);
    const { emails, bad } = parseEmails(req.body.emails);
    if (bad.length) return res.redirect(303, `/admin/p/${p.id}?f=${flashId('כתובות לא תקינות: ' + bad.join(', '))}`);
    const count = (await q('SELECT count(*)::int AS n FROM recipients WHERE package_id=$1', [p.id])).rows[0].n;
    if (count + emails.length > MAX_RECIPIENTS) return res.redirect(303, `/admin/p/${p.id}?f=${flashId(`עד ${MAX_RECIPIENTS} נמענים למשלוח`)}`);
    const errors = await addRecipients(req, p, emails, req.body.send === '1');
    alert(`${req.admin} הוסיף/ה ${emails.length} נמענים למשלוח קיים.`, p.id);
    res.redirect(303, `/admin/p/${p.id}?${errors.length ? 'f=' + flashId(errors.join(' | ')) : 'm=added'}`);
  } catch (e) { next(e); }
});

router.post('/p/:id/extend', form, async (req, res, next) => {
  try {
    const p = await loadPkg(req, res);
    if (!p) return;
    const days = Math.min(365, Math.max(1, parseInt(req.body.days, 10) || 14));
    if (p.status === 'ready') {
      await q('UPDATE packages SET expires_at = now() + make_interval(days => $2) WHERE id=$1', [p.id, days]);
      await audit(req.admin, 'package_expiry_set', meta(req, { packageId: p.id, details: { days } }));
      alert(`${req.admin} שינה/תה את תוקף המשלוח ל-${days} ימים מהיום.`, p.id);
    }
    res.redirect(303, `/admin/p/${p.id}?m=extended`);
  } catch (e) { next(e); }
});

router.post('/p/:id/revoke', async (req, res, next) => {
  try {
    const p = await loadPkg(req, res);
    if (!p) return;
    await q(`UPDATE packages SET status='revoked' WHERE id=$1 AND status='ready'`, [p.id]);
    await audit(req.admin, 'package_revoked', meta(req, { packageId: p.id }));
    res.redirect(303, `/admin/p/${p.id}?m=pkg_revoked`);
  } catch (e) { next(e); }
});

router.post('/p/:id/delete', async (req, res, next) => {
  try {
    const p = await loadPkg(req, res);
    if (!p) return;
    if (p.status === 'uploading') return res.redirect(303, `/admin/p/${p.id}?f=${flashId('אי אפשר למחוק משלוח שעדיין בהעלאה')}`);
    await deleteObject(p.s3_key);
    await q(`UPDATE packages SET status='deleted', deleted_at=now(), wrapped_key=NULL WHERE id=$1`, [p.id]);
    await audit(req.admin, 'package_deleted', meta(req, { packageId: p.id }));
    res.redirect(303, `/admin/p/${p.id}?m=deleted`);
  } catch (e) { next(e); }
});

// ---------- פעולות על נמען ----------
async function loadRec(req, res) {
  if (!uuidOk(req.params.rid)) { res.status(404).send('לא נמצא'); return null; }
  const r = (await q(`SELECT r.*, row_to_json(p) AS pkg FROM recipients r JOIN packages p ON p.id=r.package_id WHERE r.id=$1`, [req.params.rid])).rows[0];
  if (!r) { res.status(404).send('לא נמצא'); return null; }
  return r;
}
const pkgActive = (p) => p.status === 'ready' && new Date(p.expires_at) > new Date();

router.post('/r/:rid/invite', async (req, res, next) => {
  try {
    const r = await loadRec(req, res);
    if (!r) return;
    if (r.revoked_at || !pkgActive(r.pkg)) return res.redirect(303, `/admin/p/${r.package_id}?f=${flashId('הגישה אינה פעילה')}`);
    try { await invite(req, r, r.pkg); } catch (e) { return res.redirect(303, `/admin/p/${r.package_id}?f=${flashId(e.message)}`); }
    res.redirect(303, `/admin/p/${r.package_id}?m=invited`);
  } catch (e) { next(e); }
});

router.post('/r/:rid/link', async (req, res, next) => {
  try {
    const r = await loadRec(req, res);
    if (!r) return;
    if (r.revoked_at || !pkgActive(r.pkg)) return res.redirect(303, `/admin/p/${r.package_id}?f=${flashId('הגישה אינה פעילה')}`);
    const { link, expiresAt } = await rotateLink(r.id);
    await audit(req.admin, 'link_generated', meta(req, { packageId: r.package_id, recipientId: r.id, details: { email: r.email } }));
    alert(`${req.admin} הפיק/ה קישור גישה ידני עבור ${r.email}.`, r.package_id);
    res.set('Cache-Control', 'no-store');
    res.locals.render('קישור אישי', `<div class="card narrow"><h1>קישור אישי</h1>
<p>הקישור עבור <b dir="ltr">${esc(r.email)}</b>. הוא מוצג פעם אחת בלבד, ביטל את הקישור הקודם, ובתוקף עד ${dt(expiresAt)}.</p>
<p>גם עם הקישור, הכניסה דורשת קוד שיישלח לתיבת הדוא"ל של הנמען.</p>
<input readonly value="${esc(link)}" dir="ltr" class="copy" id="link"><button type="button" data-copy="link">העתקה</button>
<p><a href="/admin/p/${r.package_id}">חזרה למשלוח</a></p></div>`);
  } catch (e) { next(e); }
});

router.post('/r/:rid/revoke', async (req, res, next) => {
  try {
    const r = await loadRec(req, res);
    if (!r) return;
    await q('UPDATE recipients SET revoked_at=now(), token_hash=NULL WHERE id=$1', [r.id]);
    await q('DELETE FROM sessions WHERE recipient_id=$1', [r.id]);
    await audit(req.admin, 'recipient_revoked', meta(req, { packageId: r.package_id, recipientId: r.id, details: { email: r.email } }));
    res.redirect(303, `/admin/p/${r.package_id}?m=revoked`);
  } catch (e) { next(e); }
});

// ---------- נוסח האישור ----------
router.get('/consent', async (req, res, next) => {
  try {
    const versions = (await q('SELECT * FROM consent_versions ORDER BY id DESC LIMIT 20')).rows;
    const cur = versions[0];
    res.locals.render('נוסח האישור', `${flash(req.query.m === 'saved' ? 'נשמרה גרסה חדשה של הנוסח' : '')}
<h1>נוסח האישור</h1>
<p class="muted">הנמענים יאשרו את הגרסה העדכנית לפני כל הורדה. שינוי הנוסח מחייב גם מי שכבר אישר לאשר שוב.
אפשר להשתמש ב-<code>{{package}}</code> (כותרת המשלוח), <code>{{email}}</code> ו-<code>{{date}}</code>. שורה ריקה מפרידה בין פסקאות.</p>
<form method="post" action="/admin/consent" class="card stack">
<label>הנוסח<textarea name="body" rows="14" required maxlength="20000">${esc(cur.body)}</textarea></label>
<label>טקסט תיבת הסימון<input name="checkbox" required maxlength="300" value="${esc(cur.checkbox)}"></label>
<button>שמירת גרסה חדשה</button></form>
<h2>גרסאות</h2>
${versions.map((v) => `<details class="card"><summary>גרסה ${v.id} · ${dt(v.created_at)} · ${esc(v.created_by)}</summary><div class="consent">${textToHtml(v.body)}</div><p><b>☑ ${esc(v.checkbox)}</b></p></details>`).join('')}`);
  } catch (e) { next(e); }
});

router.post('/consent', form, async (req, res, next) => {
  try {
    const body = String(req.body.body || '').replace(/\r\n/g, '\n').trim();
    const checkbox = String(req.body.checkbox || '').trim();
    if (!body || !checkbox) return res.redirect(303, '/admin/consent');
    const r = await q('INSERT INTO consent_versions(body, checkbox, created_by) VALUES ($1,$2,$3) RETURNING id', [body, checkbox, req.admin]);
    await audit(req.admin, 'consent_updated', meta(req, { details: { version: r.rows[0].id } }));
    res.redirect(303, '/admin/consent?m=saved');
  } catch (e) { next(e); }
});

// ---------- יומן כללי ----------
router.get('/audit', async (req, res, next) => {
  try {
    if (!rateLimited(`view:${req.admin}:audit`, 1, 60 * 60e3)) await audit(req.admin, 'admin_view_audit', meta(req));
    const log = (await q(`SELECT l.*, p.title FROM audit_log l LEFT JOIN packages p ON p.id=l.package_id ORDER BY l.id DESC LIMIT 500`)).rows;
    res.locals.render('יומן', `<h1>יומן פעילות</h1><p class="muted">500 האירועים האחרונים. היומן ניתן להוספה בלבד.</p>
<table class="log"><thead><tr><th>מתי</th><th>מי</th><th>פעולה</th><th>משלוח</th><th>IP</th><th>פרטים</th></tr></thead><tbody>
${log.map((l) => `<tr><td>${dt(l.at)}</td><td dir="ltr">${esc(l.actor)}</td><td>${esc(l.action)}</td><td>${l.package_id ? `<a href="/admin/p/${l.package_id}">${esc(l.title || '')}</a>` : ''}</td><td dir="ltr" class="muted">${esc(l.ip || '')}</td><td class="muted small">${l.details ? esc(JSON.stringify(l.details)) : ''}</td></tr>`).join('')}
</tbody></table>`);
  } catch (e) { next(e); }
});
