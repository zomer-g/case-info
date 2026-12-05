// אחסון באובייקטים (S3 של xhostd). כל קובץ נכתב מוצפן בלבד; הטקסט הגלוי לא נוגע בדיסק.
import crypto from 'node:crypto';
import { PassThrough, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { S3Client, GetObjectCommand, DeleteObjectCommand, ListMultipartUploadsCommand, AbortMultipartUploadCommand } from '@aws-sdk/client-s3';
import { Upload } from '@aws-sdk/lib-storage';
import { decryptStream, encryptStream, newDataKey, unwrapKey, wrapKey } from './crypto.js';

const Bucket = process.env.S3_BUCKET;
const s3 = new S3Client({
  endpoint: process.env.S3_ENDPOINT,
  region: process.env.S3_REGION || 'auto',
  forcePathStyle: true,
  // SDK 3.729+ מוסיף checksum כברירת מחדל, ויש שרתי S3 שאינם של AWS שדוחים אותו.
  requestChecksumCalculation: 'WHEN_REQUIRED',
  responseChecksumValidation: 'WHEN_REQUIRED',
  credentials: { accessKeyId: process.env.S3_ACCESS_KEY_ID, secretAccessKey: process.env.S3_SECRET_ACCESS_KEY },
});

export class UserError extends Error {}

const ZIP_MAGIC = [Buffer.from('PK\x03\x04', 'latin1'), Buffer.from('PK\x05\x06', 'latin1')];

/** מצפין ומעלה. מחזיר { wrappedKey, size, sha256 }. בודק שהקובץ הוא ZIP לפי חתימת הפתיחה. */
export async function putEncrypted(key, plainStream, packageId) {
  const dek = newDataKey();
  const hash = crypto.createHash('sha256');
  let size = 0;
  let head = Buffer.alloc(0);
  const meter = new Transform({
    transform(chunk, _e, cb) {
      if (head.length < 4) {
        head = Buffer.concat([head, chunk.subarray(0, 4 - head.length)]);
        if (head.length === 4 && !ZIP_MAGIC.some((m) => m.equals(head))) return cb(new UserError('הקובץ אינו קובץ ZIP תקין'));
      }
      hash.update(chunk);
      size += chunk.length;
      cb(null, chunk);
    },
    flush(cb) { cb(size < 4 ? new UserError('הקובץ ריק או אינו ZIP') : null); },
  });
  const body = new PassThrough();
  const upload = new Upload({
    client: s3,
    params: { Bucket, Key: key, Body: body, ContentType: 'application/octet-stream' },
    queueSize: 2,
    partSize: 8 * 1024 * 1024,
  });
  const done = upload.done();
  done.catch((e) => body.destroy(e));
  try {
    await pipeline(plainStream, meter, encryptStream(dek), body);
    await done;
  } catch (e) {
    await upload.abort().catch(() => {});
    await deleteObject(key).catch(() => {});
    throw e;
  }
  return { wrappedKey: wrapKey(dek, packageId), size, sha256: hash.digest('hex') };
}

/** מפענח ומזרים ליעד (תגובת HTTP). */
export async function streamDecrypted(pkg, dest) {
  const dek = unwrapKey(pkg.wrapped_key, pkg.id);
  const r = await s3.send(new GetObjectCommand({ Bucket, Key: pkg.s3_key }));
  await pipeline(r.Body, decryptStream(dek), dest);
}

export async function deleteObject(key) {
  if (key) await s3.send(new DeleteObjectCommand({ Bucket, Key: key }));
}

/**
 * מבטל העלאות multipart שנפתחו לפני יותר מ-`hours` שעות ולא הושלמו (למשל אם התהליך קרס
 * באמצע העלאה). החלקים שלהן תופסים מקום באחסון ומכילים מידע מוצפן חלקי. מחזיר כמה בוטלו.
 */
export async function abortStaleMultipart(hours = 12) {
  const cutoff = Date.now() - hours * 3600e3;
  let aborted = 0;
  let KeyMarker;
  let UploadIdMarker;
  for (let page = 0; page < 20; page++) {
    const r = await s3.send(new ListMultipartUploadsCommand({ Bucket, Prefix: 'pkg/', KeyMarker, UploadIdMarker }));
    for (const u of r.Uploads || []) {
      if (u.Initiated && new Date(u.Initiated).getTime() < cutoff) {
        await s3.send(new AbortMultipartUploadCommand({ Bucket, Key: u.Key, UploadId: u.UploadId }));
        aborted++;
      }
    }
    if (!r.IsTruncated) break;
    KeyMarker = r.NextKeyMarker;
    UploadIdMarker = r.NextUploadIdMarker;
  }
  return aborted;
}
