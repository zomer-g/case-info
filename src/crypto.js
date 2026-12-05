// הצפנת קבצים באחסון: לכל קובץ מפתח אקראי משלו (DEK), שמוצפן ("עטוף") במפתח-על
// הנגזר מהסוד FILE_MASTER_KEY. הקובץ מוצפן במקטעים של 1MiB, כל מקטע ב-AES-256-GCM
// עם nonce ייחודי ומספר סידורי ב-AAD, ולכן החלפת סדר, השמטה או קטיעה של מקטעים נתפסות.
//
// מבנה הקובץ המוצפן:
//   "CIF1" (4) | nonce-prefix (8) | frames...
//   frame = flag(1: 1=אחרון) | ctLen(4, BE) | ciphertext | tag(16)
import crypto from 'node:crypto';
import { Transform } from 'node:stream';

const MAGIC = Buffer.from('CIF1');
export const CHUNK = 1 << 20;

let kekCache = null;
function kek() {
  if (kekCache) return kekCache;
  const secret = process.env.FILE_MASTER_KEY;
  if (!secret || secret.length < 32) throw new Error('FILE_MASTER_KEY חסר או קצר מדי');
  kekCache = Buffer.from(crypto.hkdfSync('sha256', Buffer.from(secret), Buffer.alloc(0), 'case-info file-kek v1', 32));
  return kekCache;
}

export function newDataKey() { return crypto.randomBytes(32); }

export function wrapKey(dek, aad) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', kek(), iv);
  c.setAAD(Buffer.from(String(aad)));
  const ct = Buffer.concat([c.update(dek), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64');
}

export function unwrapKey(wrapped, aad) {
  const b = Buffer.from(wrapped, 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', kek(), b.subarray(0, 12));
  d.setAAD(Buffer.from(String(aad)));
  d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]);
}

// HMAC עם סוד השרת — לגיבוב אסימוני קישור, קודי כניסה ומזהי session. גם מי שקורא את
// מסד הנתונים לא יכול לשחזר מהם קישור או קוד.
export function hmac(value) {
  const pepper = process.env.HMAC_PEPPER;
  if (!pepper || pepper.length < 32) throw new Error('HMAC_PEPPER חסר או קצר מדי');
  return crypto.createHmac('sha256', pepper).update(String(value)).digest('hex');
}

export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');

export function safeEqualHex(a, b) {
  const x = Buffer.from(String(a), 'hex');
  const y = Buffer.from(String(b), 'hex');
  return x.length === y.length && x.length > 0 && crypto.timingSafeEqual(x, y);
}

class ByteQueue {
  constructor() { this.bufs = []; this.n = 0; }
  push(b) { if (b.length) { this.bufs.push(b); this.n += b.length; } }
  peek(k) {
    if (this.bufs[0].length >= k) return this.bufs[0].subarray(0, k);
    return Buffer.concat(this.bufs).subarray(0, k);
  }
  take(k) {
    const out = [];
    let need = k;
    while (need > 0) {
      const b = this.bufs[0];
      if (b.length <= need) { out.push(b); this.bufs.shift(); need -= b.length; }
      else { out.push(b.subarray(0, need)); this.bufs[0] = b.subarray(need); need = 0; }
    }
    this.n -= k;
    return out.length === 1 ? out[0] : Buffer.concat(out);
  }
}

function frameParams(prefix, counter, last) {
  const iv = Buffer.alloc(12);
  prefix.copy(iv, 0);
  iv.writeUInt32BE(counter, 8);
  const aad = Buffer.alloc(9);
  MAGIC.copy(aad, 0);
  aad.writeUInt32BE(counter, 4);
  aad[8] = last ? 1 : 0;
  return { iv, aad };
}

export function encryptStream(dek) {
  const prefix = crypto.randomBytes(8);
  const q = new ByteQueue();
  let counter = 0;
  let headerSent = false;
  const frame = (pt, last) => {
    if (counter > 0xffffffff) throw new Error('הקובץ גדול מדי');
    const { iv, aad } = frameParams(prefix, counter++, last);
    const c = crypto.createCipheriv('aes-256-gcm', dek, iv);
    c.setAAD(aad);
    const ct = Buffer.concat([c.update(pt), c.final()]);
    const hdr = Buffer.alloc(5);
    hdr[0] = last ? 1 : 0;
    hdr.writeUInt32BE(ct.length, 1);
    return Buffer.concat([hdr, ct, c.getAuthTag()]);
  };
  const header = (t) => { if (!headerSent) { t.push(Buffer.concat([MAGIC, prefix])); headerSent = true; } };
  return new Transform({
    transform(chunk, _enc, cb) {
      try {
        header(this);
        q.push(chunk);
        // תמיד משאירים לפחות בית אחד בתור, כדי שהמקטע האחרון ייצא ב-flush עם דגל "אחרון".
        while (q.n > CHUNK) this.push(frame(q.take(CHUNK), false));
        cb();
      } catch (e) { cb(e); }
    },
    flush(cb) {
      try {
        header(this);
        this.push(frame(q.n ? q.take(q.n) : Buffer.alloc(0), true));
        cb();
      } catch (e) { cb(e); }
    },
  });
}

export function decryptStream(dek) {
  const q = new ByteQueue();
  let prefix = null;
  let counter = 0;
  let done = false;
  return new Transform({
    transform(chunk, _enc, cb) {
      try {
        q.push(chunk);
        if (!prefix) {
          if (q.n < 12) return cb();
          const h = q.take(12);
          if (!h.subarray(0, 4).equals(MAGIC)) throw new Error('קובץ מוצפן לא תקין');
          prefix = Buffer.from(h.subarray(4));
        }
        for (;;) {
          if (done) { if (q.n) throw new Error('נתונים עודפים אחרי המקטע האחרון'); break; }
          if (q.n < 5) break;
          const hdr = q.peek(5);
          const last = hdr[0] === 1;
          const len = hdr.readUInt32BE(1);
          if (hdr[0] > 1 || len > CHUNK) throw new Error('מקטע לא תקין');
          if (q.n < 5 + len + 16) break;
          q.take(5);
          const ct = q.take(len);
          const tag = q.take(16);
          const { iv, aad } = frameParams(prefix, counter++, last);
          const d = crypto.createDecipheriv('aes-256-gcm', dek, iv);
          d.setAAD(aad);
          d.setAuthTag(tag);
          this.push(Buffer.concat([d.update(ct), d.final()]));
          if (last) done = true;
        }
        cb();
      } catch (e) { cb(e); }
    },
    flush(cb) { cb(done ? null : new Error('הקובץ המוצפן קטוע')); },
  });
}
