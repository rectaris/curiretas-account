ALTER TABLE users ADD COLUMN last_login_provider TEXT;

CREATE UNIQUE INDEX external_identities_user_provider_idx
  ON external_identities(user_id, provider);

DROP INDEX oauth_login_attempts_expires_at_idx;
ALTER TABLE oauth_login_attempts RENAME TO oauth_login_attempts_google;

CREATE TABLE oauth_login_attempts (
  state_hash TEXT PRIMARY KEY,
  provider TEXT NOT NULL DEFAULT 'google',
  purpose TEXT NOT NULL DEFAULT 'login' CHECK (purpose IN ('login', 'link')),
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  code_verifier TEXT CHECK (
    code_verifier IS NULL OR length(code_verifier) BETWEEN 43 AND 128
  ),
  nonce TEXT CHECK (nonce IS NULL OR length(nonce) BETWEEN 16 AND 255),
  return_path TEXT CHECK (
    return_path IS NULL OR length(return_path) BETWEEN 1 AND 512
  ),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  CHECK (expires_at > created_at),
  CHECK (
    (purpose = 'login' AND user_id IS NULL AND return_path IS NOT NULL) OR
    (purpose = 'link' AND user_id IS NOT NULL AND return_path IS NULL)
  )
);

INSERT INTO oauth_login_attempts
  (state_hash, provider, purpose, user_id, code_verifier, nonce, return_path,
   created_at, expires_at, consumed_at)
SELECT state_hash, 'google', 'login', NULL, code_verifier, nonce, return_path,
       created_at, expires_at, consumed_at
FROM oauth_login_attempts_google;

DROP TABLE oauth_login_attempts_google;

CREATE INDEX oauth_login_attempts_expires_at_idx
  ON oauth_login_attempts(expires_at);
