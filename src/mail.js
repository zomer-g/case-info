// שליחת דואר דרך Resend (https://resend.com). המיילים לא כוללים את שם התיק או תוכן —
// רק קישור/קוד ותוקף — כדי שתיבת דואר שנפרצה או תצוגה מקדימה לא יחשפו מידע.
import { esc } from './views.js';

export const mailConfigured = () => Boolean(process.env.RESEND_API_KEY && process.env.MAIL_FROM);

async function send(to, subject, html, text) {
  if (!mailConfigured()) throw new Error('שליחת דואר לא הוגדרה (RESEND_API_KEY / MAIL_FROM)');
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${process.env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: process.env.MAIL_FROM, to: [to], subject, html, text }),
    signal: AbortSignal.timeout(15000),
  });
  if (!r.ok) {
    const body = await r.text().catch(() => '');
    throw new Error(`Resend ${r.status}: ${body.slice(0, 300)}`);
  }
}

const sender = () => process.env.SENDER_NAME || 'השולח';

// מיתוג תואם z-g.co.il. סגנונות מוטמעים בלבד — זה מה שתוכנות דואר מציגות באופן אמין.
const wrap = (inner) => `<!doctype html><html dir="rtl" lang="he"><body style="margin:0;padding:0;background:#f3f4f6">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f3f4f6;padding:24px 0"><tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#ffffff;border-radius:10px;overflow:hidden;direction:rtl;text-align:right;font-family:Heebo,Arial,Helvetica,sans-serif;color:#1a1a2e;line-height:1.65">
<tr><td style="background:#1a365d;padding:20px 28px;border-bottom:3px solid #c9a84c">
<span style="font-size:24px;font-weight:800;color:#ffffff">זומר</span>
<span style="font-size:13px;color:#dcc484;padding-right:8px">משפט · טכנולוגיה · מידע</span></td></tr>
<tr><td style="padding:28px">${inner}</td></tr>
<tr><td style="padding:16px 28px;background:#f8f9fb;color:#414a57;font-size:12px;border-top:1px solid #e5e7eb">
הודעה זו נשלחה באופן אוטומטי ממערכת העברת החומרים המאובטחת. לבירורים: <a href="mailto:Office@z-g.co.il" style="color:#1a365d">Office@z-g.co.il</a></td></tr>
</table></td></tr></table></body></html>`;

export function sendInvite(to, link, expiresText) {
  const s = esc(sender());
  return send(
    to,
    `${sender()} שיתף/ה איתך חומרים באופן מאובטח`,
    wrap(`<p>שלום,</p><p>${s} שיתף/ה איתך חומרים באופן מאובטח.</p>
<p><a href="${esc(link)}" style="display:inline-block;background:#c9a84c;color:#0b1a2f;font-weight:700;padding:12px 24px;border-radius:8px;text-decoration:none">כניסה לצפייה ולהורדה</a></p>
<p>בכניסה יישלח קוד אימות לכתובת זו. הקישור אישי — נא לא להעבירו לאחרים.<br>הקישור בתוקף עד ${esc(expiresText)}. אחרי מועד זה אפשר לבקש מהשולח קישור חדש.</p>`),
    `שלום,\n${sender()} שיתף/ה איתך חומרים באופן מאובטח.\nלכניסה: ${link}\nבכניסה יישלח קוד אימות לכתובת זו. הקישור אישי — נא לא להעבירו.\nהקישור בתוקף עד ${expiresText}. אחרי מועד זה אפשר לבקש מהשולח קישור חדש.`,
  );
}

export function sendCode(to, code) {
  return send(
    to,
    'קוד האימות שלך', // הקוד לא בשורת הנושא — שלא יופיע בתצוגה מקדימה או במסך נעול
    wrap(`<p>קוד האימות שלך:</p><p style="font-size:30px;letter-spacing:8px;font-weight:800;color:#1a365d;background:#fbf8ef;border:1px solid #eadfbf;border-radius:8px;padding:12px;text-align:center;direction:ltr">${esc(code)}</p><p>הקוד תקף ל-10 דקות. אם לא ביקשת קוד — אפשר להתעלם מהודעה זו.</p>`),
    `קוד האימות שלך: ${code}\nהקוד תקף ל-10 דקות. אם לא ביקשת קוד — אפשר להתעלם.`,
  );
}

// התראה למנהל על פעולה רגישה. כוללת רק את סוג הפעולה וקישור למשלוח — בלי כותרת התיק.
export function sendAlert(text, packageId = null) {
  const to = process.env.ALERT_EMAIL || (process.env.ADMIN_EMAILS || '').split(/[\s,;]+/).filter(Boolean)[0];
  if (!to || !mailConfigured()) return Promise.resolve();
  const base = (process.env.PUBLIC_URL || '').replace(/\/$/, '');
  const link = packageId && base ? `${base}/admin/p/${packageId}` : null;
  return send(
    to,
    'התראת אבטחה — העברת חומרים',
    wrap(`<p>${esc(text)}</p>${link ? `<p><a href="${esc(link)}" style="color:#1a365d">פתיחת המשלוח בממשק הניהול</a></p>` : ''}<p style="color:#414a57;font-size:13px">אם לא את/ה ביצעת פעולה זו — יש לבטל מיד את המשלוח ולבדוק את היומן.</p>`),
    `${text}${link ? `
${link}` : ''}`,
  );
}
