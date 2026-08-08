import type { OAuthProviderName } from "./identity-provider";

export type OAuthPurpose = "login" | "link";

export type OAuthLoginAttempt = {
  provider: OAuthProviderName;
  purpose: OAuthPurpose;
  userId: string | null;
  codeVerifier: string | null;
  nonce: string | null;
  returnPath: string | null;
};

type OAuthLoginAttemptRow = {
  provider: string;
  purpose: string;
  user_id: string | null;
  code_verifier: string | null;
  nonce: string | null;
  return_path: string | null;
};

export type LoginHandoff = {
  userId: string;
  returnPath: string;
  sessionGroupId: string | null;
};

type LoginHandoffRow = {
  user_id: string;
  return_path: string;
  session_group_id: string | null;
};

export const deleteExpiredLoginArtifacts = async (
  db: D1Database,
  now: number,
): Promise<void> => {
  await db.batch([
    db
      .prepare("DELETE FROM oauth_login_attempts WHERE expires_at <= ?1")
      .bind(now),
    db.prepare("DELETE FROM login_handoffs WHERE expires_at <= ?1").bind(now),
  ]);
};

export const createOAuthLoginAttempt = async (
  db: D1Database,
  input: {
    stateHash: string;
    provider: OAuthProviderName;
    purpose: OAuthPurpose;
    userId: string | null;
    codeVerifier: string | null;
    nonce: string | null;
    returnPath: string | null;
    now: number;
    expiresAt: number;
  },
): Promise<void> => {
  await db
    .prepare(
      `INSERT INTO oauth_login_attempts
         (state_hash, provider, purpose, user_id, code_verifier, nonce,
          return_path, created_at, expires_at, consumed_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)`,
    )
    .bind(
      input.stateHash,
      input.provider,
      input.purpose,
      input.userId,
      input.codeVerifier,
      input.nonce,
      input.returnPath,
      input.now,
      input.expiresAt,
    )
    .run();
};

export const consumeOAuthLoginAttempt = async (
  db: D1Database,
  stateHash: string,
  now: number,
): Promise<OAuthLoginAttempt | null> => {
  const row = await db
    .prepare(
      `UPDATE oauth_login_attempts
       SET consumed_at = ?2
       WHERE state_hash = ?1
         AND consumed_at IS NULL
         AND expires_at > ?2
       RETURNING provider, purpose, user_id, code_verifier, nonce, return_path`,
    )
    .bind(stateHash, now)
    .first<OAuthLoginAttemptRow>();
  if (!row) return null;
  if (
    (row.provider !== "google" && row.provider !== "discord") ||
    (row.purpose !== "login" && row.purpose !== "link")
  ) {
    throw new Error("OAuth login attempt contained unsupported values.");
  }
  return {
    provider: row.provider,
    purpose: row.purpose,
    userId: row.user_id,
    codeVerifier: row.code_verifier,
    nonce: row.nonce,
    returnPath: row.return_path,
  };
};

export const createAccountSessionAndHandoff = async (
  db: D1Database,
  input: {
    sessionTokenHash: string;
    handoffCodeHash: string;
    userId: string;
    sessionGroupId: string;
    returnPath: string;
    now: number;
    sessionExpiresAt: number;
    handoffExpiresAt: number;
  },
): Promise<void> => {
  await db.batch([
    db
      .prepare(
        `INSERT INTO sessions
           (token_hash, user_id, created_at, expires_at, revoked_at, audience,
            session_group_id)
         VALUES (?1, ?2, ?3, ?4, NULL, 'accounts', ?5)`,
      )
      .bind(
        input.sessionTokenHash,
        input.userId,
        input.now,
        input.sessionExpiresAt,
        input.sessionGroupId,
      ),
    db
      .prepare(
        `INSERT INTO login_handoffs
           (code_hash, user_id, return_path, created_at, expires_at, consumed_at,
            session_group_id)
         VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6)`,
      )
      .bind(
        input.handoffCodeHash,
        input.userId,
        input.returnPath,
        input.now,
        input.handoffExpiresAt,
        input.sessionGroupId,
      ),
  ]);
};

export const consumeLoginHandoff = async (
  db: D1Database,
  codeHash: string,
  now: number,
): Promise<LoginHandoff | null> => {
  const row = await db
    .prepare(
      `UPDATE login_handoffs
       SET consumed_at = ?2
       WHERE code_hash = ?1
         AND consumed_at IS NULL
         AND expires_at > ?2
       RETURNING user_id, return_path, session_group_id`,
    )
    .bind(codeHash, now)
    .first<LoginHandoffRow>();
  return row
    ? {
        userId: row.user_id,
        returnPath: row.return_path,
        sessionGroupId: row.session_group_id,
      }
    : null;
};
