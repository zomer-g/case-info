import pg from 'pg';

const url = process.env.DATABASE_URL;
if (!url) throw new Error('DATABASE_URL חסר');

export const pool = new pg.Pool({
  connectionString: url,
  max: 8,
  ssl: /sslmode=(require|verify)/.test(url) ? { rejectUnauthorized: false } : undefined,
});

export const q = (text, params) => pool.query(text, params);

const SCHEMA = `
CREATE TABLE IF NOT EXISTS consent_versions (
  id          serial PRIMARY KEY,
  body        text NOT NULL,
  checkbox    text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  created_by  text
);

CREATE TABLE IF NOT EXISTS packages (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title        text NOT NULL,
  note         text,
  file_name    text NOT NULL,
  size_bytes   bigint,
  sha256       text,
  s3_key       text,
  wrapped_key  text,
  status       text NOT NULL DEFAULT 'uploading',
  expires_at   timestamptz NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  created_by   text,
  deleted_at   timestamptz
);

CREATE TABLE IF NOT EXISTS recipients (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  package_id     uuid NOT NULL REFERENCES packages(id),
  email          text NOT NULL,
  token_hash     text UNIQUE,
  last_invite_at timestamptz,
  revoked_at     timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (package_id, email)
);

ALTER TABLE recipients ADD COLUMN IF NOT EXISTS otp_reset_at timestamptz;
-- לקישור ההזמנה תוקף משלו (LINK_HOURS), קצר מתוקף המשלוח. קישורים ישנים בלי תוקף מקבלים 72 שעות מההזמנה.
ALTER TABLE recipients ADD COLUMN IF NOT EXISTS token_expires_at timestamptz;
UPDATE recipients SET token_expires_at = coalesce(last_invite_at, created_at) + interval '72 hours'
  WHERE token_expires_at IS NULL AND token_hash IS NOT NULL;

CREATE TABLE IF NOT EXISTS otp_codes (
  id            bigserial PRIMARY KEY,
  recipient_id  uuid NOT NULL REFERENCES recipients(id),
  code_hash     text NOT NULL,
  expires_at    timestamptz NOT NULL,
  attempts      int NOT NULL DEFAULT 0,
  used_at       timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  ip            text
);
CREATE INDEX IF NOT EXISTS otp_codes_recipient ON otp_codes(recipient_id, created_at DESC);

CREATE TABLE IF NOT EXISTS sessions (
  id_hash       text PRIMARY KEY,
  recipient_id  uuid NOT NULL REFERENCES recipients(id),
  expires_at    timestamptz NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  ip            text,
  user_agent    text
);

CREATE TABLE IF NOT EXISTS acceptances (
  id                  bigserial PRIMARY KEY,
  recipient_id        uuid NOT NULL REFERENCES recipients(id),
  consent_version_id  int NOT NULL REFERENCES consent_versions(id),
  rendered_text       text NOT NULL,
  text_sha256         text NOT NULL,
  full_name           text NOT NULL,
  accepted_at         timestamptz NOT NULL DEFAULT now(),
  ip                  text,
  user_agent          text
);

CREATE TABLE IF NOT EXISTS downloads (
  id            bigserial PRIMARY KEY,
  recipient_id  uuid NOT NULL REFERENCES recipients(id),
  started_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz,
  completed     boolean NOT NULL DEFAULT false,
  ip            text,
  user_agent    text
);

-- יומן ביקורת: הוספה בלבד. טריגרים חוסמים עדכון, TRUNCATE ומחיקה — חוץ ממחיקת רשומות
-- שעברו את תקופת השמירה (25 חודשים; התקנות דורשות לפחות 24). הטריגרים נוצרים רק אם
-- חסרים ולעולם לא נמחקים בקוד. בעל מסד הנתונים עדיין יכול לבטל אותם — ראו SECURITY.md.
CREATE TABLE IF NOT EXISTS audit_log (
  id            bigserial PRIMARY KEY,
  at            timestamptz NOT NULL DEFAULT now(),
  actor         text NOT NULL,
  action        text NOT NULL,
  package_id    uuid,
  recipient_id  uuid,
  ip            text,
  details       jsonb
);
CREATE INDEX IF NOT EXISTS audit_log_package ON audit_log(package_id, at DESC);

CREATE OR REPLACE FUNCTION audit_log_append_only() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'DELETE' AND OLD.at < now() - interval '25 months' THEN RETURN OLD; END IF;
  RAISE EXCEPTION 'audit_log is append-only';
END; $$ LANGUAGE plpgsql;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname='audit_log_no_change' AND tgrelid='audit_log'::regclass) THEN
    CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
      FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname='audit_log_no_truncate' AND tgrelid='audit_log'::regclass) THEN
    CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
      FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();
  END IF;
END $$;
`;

export const DEFAULT_CONSENT = {
  body: `[נוסח זמני — יוחלף בנוסח הסופי]

אני, החתום/ה מטה, מאשר/ת כי החומר המועבר אליי במסגרת "{{package}}" נמסר לי לשימוש אישי בלבד ולמטרה שלשמה נמסר.

אני מתחייב/ת לשמור את החומר בסודיות, לא להעבירו לאחר, לא לפרסמו ולא להעתיקו, אלא באישור מראש ובכתב.

כתובת הדוא"ל שלי: {{email}}
תאריך: {{date}}`,
  checkbox: 'קראתי את הנוסח שלעיל ואני מסכים/ה לו',
};

export async function migrate() {
  await q(SCHEMA);
  const r = await q('SELECT count(*)::int AS n FROM consent_versions');
  if (r.rows[0].n === 0) {
    await q('INSERT INTO consent_versions(body, checkbox, created_by) VALUES ($1,$2,$3)',
      [DEFAULT_CONSENT.body, DEFAULT_CONSENT.checkbox, 'system']);
  }
}

/** טרנזקציה עם client ייעודי. */
export async function tx(fn) {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    const out = await fn(c);
    await c.query('COMMIT');
    return out;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => {});
    throw e;
  } finally { c.release(); }
}

export async function audit(actor, action, { packageId = null, recipientId = null, ip = null, details = null } = {}) {
  await q('INSERT INTO audit_log(actor, action, package_id, recipient_id, ip, details) VALUES ($1,$2,$3,$4,$5,$6)',
    [actor, action, packageId, recipientId, ip, details ? JSON.stringify(details) : null]);
}
