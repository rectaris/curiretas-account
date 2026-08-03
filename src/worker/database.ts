import type { SessionAudience } from "./config";

export type AccountUser = {
  id: string;
  displayName: string;
};

type SessionRow = {
  user_id: string;
  display_name: string;
};

const DEVELOPMENT_USER: AccountUser = {
  id: "local-development-user",
  displayName: "ローカル利用者",
};

export const createDevelopmentSession = async (
  db: D1Database,
  tokenHash: string,
  now: number,
  expiresAt: number,
): Promise<AccountUser> => {
  await db.batch([
    db
      .prepare(
        `INSERT INTO users (id, display_name, status, created_at, updated_at)
         VALUES (?1, ?2, 'active', ?3, ?3)
         ON CONFLICT(id) DO UPDATE SET
           display_name = excluded.display_name,
           status = 'active',
           updated_at = excluded.updated_at`,
      )
      .bind(DEVELOPMENT_USER.id, DEVELOPMENT_USER.displayName, now),
    db
      .prepare(
        `INSERT INTO external_identities
           (provider, provider_subject, user_id, created_at)
         VALUES ('development', ?1, ?2, ?3)
         ON CONFLICT(provider, provider_subject) DO NOTHING`,
      )
      .bind(DEVELOPMENT_USER.id, DEVELOPMENT_USER.id, now),
    db
      .prepare(
        `INSERT INTO sessions
           (token_hash, user_id, created_at, expires_at, revoked_at, audience)
         VALUES (?1, ?2, ?3, ?4, NULL, 'accounts')`,
      )
      .bind(tokenHash, DEVELOPMENT_USER.id, now, expiresAt),
  ]);

  return DEVELOPMENT_USER;
};

export const findActiveSessionUser = async (
  db: D1Database,
  tokenHash: string,
  audience: SessionAudience,
  now: number,
): Promise<AccountUser | null> => {
  const row = await db
    .prepare(
      `SELECT users.id AS user_id, users.display_name
       FROM sessions
       INNER JOIN users ON users.id = sessions.user_id
       WHERE sessions.token_hash = ?1
         AND sessions.audience = ?2
         AND sessions.revoked_at IS NULL
         AND sessions.expires_at > ?3
         AND users.status = 'active'
       LIMIT 1`,
    )
    .bind(tokenHash, audience, now)
    .first<SessionRow>();

  if (!row) return null;
  return { id: row.user_id, displayName: row.display_name };
};

export const revokeSession = async (
  db: D1Database,
  tokenHash: string,
  audience: SessionAudience,
  now: number,
): Promise<void> => {
  await db
    .prepare(
      `UPDATE sessions
       SET revoked_at = ?2
       WHERE token_hash = ?1
         AND audience = ?3
         AND revoked_at IS NULL`,
    )
    .bind(tokenHash, now, audience)
    .run();
};

export const createSession = async (
  db: D1Database,
  tokenHash: string,
  userId: string,
  audience: SessionAudience,
  now: number,
  expiresAt: number,
): Promise<void> => {
  await db
    .prepare(
      `INSERT INTO sessions
         (token_hash, user_id, created_at, expires_at, revoked_at, audience)
       VALUES (?1, ?2, ?3, ?4, NULL, ?5)`,
    )
    .bind(tokenHash, userId, now, expiresAt, audience)
    .run();
};

type ExternalIdentityRow = SessionRow;

const findExternalIdentityUser = async (
  db: D1Database,
  provider: string,
  subject: string,
): Promise<AccountUser | null> => {
  const row = await db
    .prepare(
      `SELECT users.id AS user_id, users.display_name
       FROM external_identities
       INNER JOIN users ON users.id = external_identities.user_id
       WHERE external_identities.provider = ?1
         AND external_identities.provider_subject = ?2
         AND users.status = 'active'
       LIMIT 1`,
    )
    .bind(provider, subject)
    .first<ExternalIdentityRow>();
  return row
    ? { id: row.user_id, displayName: row.display_name }
    : null;
};

export const findOrCreateExternalIdentityUser = async (
  db: D1Database,
  provider: "google",
  subject: string,
  displayName: string,
  now: number,
): Promise<AccountUser> => {
  const existing = await findExternalIdentityUser(db, provider, subject);
  if (existing) return existing;

  const user: AccountUser = {
    id: crypto.randomUUID(),
    displayName,
  };
  try {
    await db.batch([
      db
        .prepare(
          `INSERT INTO users
             (id, display_name, status, created_at, updated_at)
           VALUES (?1, ?2, 'active', ?3, ?3)`,
        )
        .bind(user.id, user.displayName, now),
      db
        .prepare(
          `INSERT INTO external_identities
             (provider, provider_subject, user_id, created_at)
           VALUES (?1, ?2, ?3, ?4)`,
        )
        .bind(provider, subject, user.id, now),
    ]);
    return user;
  } catch (error) {
    const concurrent = await findExternalIdentityUser(db, provider, subject);
    if (concurrent) return concurrent;
    throw error;
  }
};
