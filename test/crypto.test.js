import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Readable, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';

process.env.FILE_MASTER_KEY = 'x'.repeat(43);
process.env.HMAC_PEPPER = 'y'.repeat(43);
const { CHUNK, decryptStream, encryptStream, newDataKey, unwrapKey, wrapKey } = await import('../src/crypto.js');

async function collect(src, t) {
  const out = [];
  await pipeline(src, t, new Writable({ write(c, _e, cb) { out.push(c); cb(); } }));
  return Buffer.concat(out);
}
// מפצל לחתיכות בגודל אקראי כדי לבדוק גבולות מקטע.
const pieces = (buf) => {
  const parts = [];
  for (let i = 0; i < buf.length;) { const n = 1 + crypto.randomInt(200_000); parts.push(buf.subarray(i, i + n)); i += n; }
  return Readable.from(parts);
};

for (const size of [0, 1, 1000, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 12345]) {
  test(`roundtrip ${size} bytes`, async () => {
    const dek = newDataKey();
    const plain = crypto.randomBytes(size);
    const enc = await collect(pieces(plain), encryptStream(dek));
    const dec = await collect(pieces(enc), decryptStream(dek));
    assert.ok(dec.equals(plain));
  });
}

test('tamper detected', async () => {
  const dek = newDataKey();
  const enc = await collect(Readable.from([crypto.randomBytes(2 * CHUNK + 10)]), encryptStream(dek));
  enc[100] ^= 1;
  await assert.rejects(collect(Readable.from([enc]), decryptStream(dek)));
});

test('truncation detected (whole last frame dropped)', async () => {
  const dek = newDataKey();
  const enc = await collect(Readable.from([crypto.randomBytes(2 * CHUNK + 10)]), encryptStream(dek));
  const firstFrameEnd = 12 + 5 + CHUNK + 16;
  await assert.rejects(collect(Readable.from([enc.subarray(0, firstFrameEnd)]), decryptStream(dek)));
});

test('wrong key rejected', async () => {
  const enc = await collect(Readable.from([Buffer.from('hello')]), encryptStream(newDataKey()));
  await assert.rejects(collect(Readable.from([enc]), decryptStream(newDataKey())));
});

test('key wrap bound to package id', () => {
  const dek = newDataKey();
  const w = wrapKey(dek, 'pkg-1');
  assert.ok(unwrapKey(w, 'pkg-1').equals(dek));
  assert.throws(() => unwrapKey(w, 'pkg-2'));
});
