import type { SessionAudience } from "./config";
import type {
  ExternalIdentityProvider,
  OAuthProviderName,
} from "./identity-provider";

export type AccountUser = {
  id: string;
  displayName: string;
  lastLoginProvider: ExternalIdentityProvider | null;
};

type SessionRow = {
  user_id: string;
  display_name: string;
  last_login_provider: string | null;
};

const KNOWN_IDENTITY_PROVIDERS = new Set<ExternalIdentityProvider>([
  "development",
  "google",
  "discord",
]);

const parseIdentityProvider = (
  value: string | null,
): ExternalIdentityProvider | null => {
  if (value === null) return null;
  if (KNOWN_IDENTITY_PROVIDERS.has(value as ExternalIdentityProvider)) {
    return value as ExternalIdentityProvider;
  }
  throw new Error("Database returned an unknown identity provider.");
};

const toAccountUser = (row: SessionRow): AccountUser => ({
  id: row.user_id,
  displayName: row.display_name,
  lastLoginProvider: parseIdentityProvider(row.last_login_provider),
});

const DEVELOPMENT_USER: AccountUser = {
  id: "local-development-user",
  displayName: "ローカル利用者",
  lastLoginProvider: "development",
};

export const createDevelopmentSession = async (
  db: D1Database,
  tokenHash: string,
  sessionGroupId: string,
  now: number,
  expiresAt: number,
): Promise<AccountUser> => {
  await db.batch([
    db
      .prepare(
        `INSERT INTO users
           (id, display_name, status, created_at, updated_at,
            last_login_provider)
         VALUES (?1, ?2, 'active', ?3, ?3, 'development')
         ON CONFLICT(id) DO UPDATE SET
           display_name = excluded.display_name,
           status = 'active',
           updated_at = excluded.updated_at,
           last_login_provider = 'development'`,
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
           (token_hash, user_id, created_at, expires_at, revoked_at, audience,
            session_group_id)
         VALUES (?1, ?2, ?3, ?4, NULL, 'accounts', ?5)`,
      )
      .bind(tokenHash, DEVELOPMENT_USER.id, now, expiresAt, sessionGroupId),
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
      `SELECT users.id AS user_id, users.display_name,
              users.last_login_provider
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

  return row ? toAccountUser(row) : null;
};

export const listLinkedProviders = async (
  db: D1Database,
  userId: string,
): Promise<ExternalIdentityProvider[]> => {
  const result = await db
    .prepare(
      `SELECT provider
       FROM external_identities
       WHERE user_id = ?1
       ORDER BY provider`,
    )
    .bind(userId)
    .all<{ provider: string }>();
  return result.results.map((row) => {
    const provider = parseIdentityProvider(row.provider);
    if (!provider) throw new Error("External identity provider was null.");
    return provider;
  });
};

export const findLinkedDiscordSubject = async (
  db: D1Database,
  userId: string,
): Promise<string | null> => {
  const row = await db
    .prepare(
      `SELECT provider_subject
       FROM external_identities
       WHERE user_id = ?1 AND provider = 'discord'
       LIMIT 1`,
    )
    .bind(userId)
    .first<{ provider_subject: string }>();
  return row?.provider_subject ?? null;
};

export const revokeSessionGroup = async (
  db: D1Database,
  tokenHash: string,
  audience: SessionAudience,
  now: number,
): Promise<void> => {
  await db
    .prepare(
      `UPDATE sessions
       SET revoked_at = ?3
       WHERE sessions.revoked_at IS NULL
         AND EXISTS (
           SELECT 1
           FROM sessions AS current_session
           WHERE current_session.token_hash = ?1
             AND current_session.audience = ?2
             AND current_session.revoked_at IS NULL
             AND current_session.expires_at > ?3
             AND current_session.user_id = sessions.user_id
             AND (
               (
                 current_session.session_group_id IS NOT NULL
                 AND sessions.session_group_id =
                   current_session.session_group_id
               ) OR (
                 current_session.session_group_id IS NULL
                 AND sessions.token_hash = current_session.token_hash
               )
             )
         )`,
    )
    .bind(tokenHash, audience, now)
    .run();
};

export const createSession = async (
  db: D1Database,
  tokenHash: string,
  userId: string,
  audience: SessionAudience,
  sessionGroupId: string,
  now: number,
  expiresAt: number,
): Promise<void> => {
  await db
    .prepare(
      `INSERT INTO sessions
         (token_hash, user_id, created_at, expires_at, revoked_at, audience,
          session_group_id)
       VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6)`,
    )
    .bind(tokenHash, userId, now, expiresAt, audience, sessionGroupId)
    .run();
};

const findExternalIdentityUser = async (
  db: D1Database,
  provider: ExternalIdentityProvider,
  subject: string,
): Promise<AccountUser | null> => {
  const row = await db
    .prepare(
      `SELECT users.id AS user_id, users.display_name,
              users.last_login_provider
       FROM external_identities
       INNER JOIN users ON users.id = external_identities.user_id
       WHERE external_identities.provider = ?1
         AND external_identities.provider_subject = ?2
         AND users.status = 'active'
       LIMIT 1`,
    )
    .bind(provider, subject)
    .first<SessionRow>();
  return row ? toAccountUser(row) : null;
};

const recordSuccessfulLogin = async (
  db: D1Database,
  userId: string,
  provider: OAuthProviderName,
  now: number,
): Promise<void> => {
  await db
    .prepare(
      `UPDATE users
       SET last_login_provider = ?2, updated_at = ?3
       WHERE id = ?1 AND status = 'active'`,
    )
    .bind(userId, provider, now)
    .run();
};

export const findOrCreateExternalIdentityUser = async (
  db: D1Database,
  provider: OAuthProviderName,
  subject: string,
  displayName: string,
  now: number,
): Promise<AccountUser> => {
  const existing = await findExternalIdentityUser(db, provider, subject);
  if (existing) {
    await recordSuccessfulLogin(db, existing.id, provider, now);
    return { ...existing, lastLoginProvider: provider };
  }

  const user: AccountUser = {
    id: crypto.randomUUID(),
    displayName,
    lastLoginProvider: provider,
  };
  try {
    await db.batch([
      db
        .prepare(
          `INSERT INTO users
             (id, display_name, status, created_at, updated_at,
              last_login_provider)
           VALUES (?1, ?2, 'active', ?3, ?3, ?4)`,
        )
        .bind(user.id, user.displayName, now, provider),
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
    if (concurrent) {
      await recordSuccessfulLogin(db, concurrent.id, provider, now);
      return { ...concurrent, lastLoginProvider: provider };
    }
    throw error;
  }
};

export type LinkExternalIdentityResult =
  | "linked"
  | "already-linked"
  | "identity-in-use"
  | "provider-slot-in-use";

export const linkExternalIdentity = async (
  db: D1Database,
  userId: string,
  provider: OAuthProviderName,
  subject: string,
  now: number,
): Promise<LinkExternalIdentityResult> => {
  const owner = await findExternalIdentityUser(db, provider, subject);
  if (owner) return owner.id === userId ? "already-linked" : "identity-in-use";

  const occupiedSlot = await db
    .prepare(
      `SELECT 1 AS found
       FROM external_identities
       WHERE user_id = ?1 AND provider = ?2
       LIMIT 1`,
    )
    .bind(userId, provider)
    .first<{ found: number }>();
  if (occupiedSlot) return "provider-slot-in-use";

  try {
    await db
      .prepare(
        `INSERT INTO external_identities
           (provider, provider_subject, user_id, created_at)
         VALUES (?1, ?2, ?3, ?4)`,
      )
      .bind(provider, subject, userId, now)
      .run();
    return "linked";
  } catch (error) {
    const concurrentOwner = await findExternalIdentityUser(
      db,
      provider,
      subject,
    );
    if (concurrentOwner) {
      return concurrentOwner.id === userId
        ? "already-linked"
        : "identity-in-use";
    }
    const concurrentSlot = await db
      .prepare(
        `SELECT 1 AS found
         FROM external_identities
         WHERE user_id = ?1 AND provider = ?2
         LIMIT 1`,
      )
      .bind(userId, provider)
      .first<{ found: number }>();
    if (concurrentSlot) return "provider-slot-in-use";
    throw error;
  }
};

export type UnlinkExternalIdentityResult =
  | "unlinked"
  | "not-linked"
  | "only-identity";

export const unlinkExternalIdentity = async (
  db: D1Database,
  userId: string,
  provider: OAuthProviderName,
): Promise<UnlinkExternalIdentityResult> => {
  const [deletion] = await db.batch([
    db
      .prepare(
        `DELETE FROM external_identities
         WHERE user_id = ?1
           AND provider = ?2
           AND (SELECT COUNT(*) FROM external_identities WHERE user_id = ?1) > 1`,
      )
      .bind(userId, provider),
    db
      .prepare(
        `UPDATE users
         SET last_login_provider = NULL
         WHERE id = ?1
           AND last_login_provider = ?2
           AND NOT EXISTS (
             SELECT 1 FROM external_identities
             WHERE user_id = ?1 AND provider = ?2
           )`,
      )
      .bind(userId, provider),
  ]);
  if (!deletion) throw new Error("D1 did not return an unlink result.");
  if (deletion.meta.changes > 0) return "unlinked";

  const linked = await db
    .prepare(
      `SELECT 1 AS found
       FROM external_identities
       WHERE user_id = ?1 AND provider = ?2
       LIMIT 1`,
    )
    .bind(userId, provider)
    .first<{ found: number }>();
  return linked ? "only-identity" : "not-linked";
};
