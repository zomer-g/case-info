// אימות הכניסה המובנית של xhostd. הפלטפורמה מגישה את /xhost-auth/* בכל hostname של
// הערוץ, ואחרי כניסה שמה בעוגייה __Host-xhost_id אסימון JWT חתום (RS256) שה-aud שלו הוא
// ה-hostname. האתר מאמת את החתימה מול ה-JWKS בעצמו, ולכן אסימון של אתר xhostd אחר נדחה.
// הכניסה מזהה בלבד; מי מורשה ובאיזה תפקיד — טבלת users של האתר.
import jwt from 'jsonwebtoken';
import jwksRsa from 'jwks-rsa';

export const ISS = 'https://auth.xhostd.com';
export const COOKIE = '__Host-xhost_id';

export const loginUrl = (returnTo = '/') => `/xhost-auth/login?return_to=${encodeURIComponent(returnTo)}`;
export const logoutUrl = (returnTo = '/') => `/xhost-auth/logout?return_to=${encodeURIComponent(returnTo)}`;

// ה-hostnames שאסימון יכול להיות מונפק להם: של הערוץ, הדומיינים המחוברים, ו-APP_HOSTS.
export function allowedHosts(env = process.env) {
  return [env.XHOSTD_HOSTNAME, env.XHOSTD_DOMAINS, env.APP_HOSTS]
    .filter(Boolean)
    .flatMap((v) => String(v).toLowerCase().split(/[\s,]+/))
    .filter(Boolean);
}

const jwks = jwksRsa({ jwksUri: `${ISS}/xhost-auth/jwks`, cache: true, cacheMaxAge: 3600e3, rateLimit: true });
const jwksKey = (header, cb) => jwks.getSigningKey(header.kid, (e, k) => cb(e, k && k.getPublicKey()));

/**
 * @returns {Promise<{email:string, name:string|null}|null>} null כשאין אסימון תקף.
 */
export function verifyToken(token, host, { hosts = allowedHosts(), getKey = jwksKey } = {}) {
  return new Promise((resolve) => {
    if (!token) return resolve(null);
    const h = String(host || '').toLowerCase();
    // ה-aud נלקח מרשימת היתר ולא מכותרת Host כפי שהיא.
    if (!hosts.includes(h)) return resolve(null);
    jwt.verify(token, getKey, { algorithms: ['RS256'], issuer: ISS, audience: h }, (err, claims) => {
      if (err || !claims?.email || claims.email_verified === false) return resolve(null);
      // iat/auth_time — מתי האסימון הונפק (שניות); משמש לאכיפת כניסה מחדש בממשק הניהול.
      resolve({ email: String(claims.email).toLowerCase(), name: claims.name || null, issuedAt: Number(claims.auth_time || claims.iat) || null });
    });
  });
}
