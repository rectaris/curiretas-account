ALTER TABLE sessions
  ADD COLUMN audience TEXT NOT NULL DEFAULT 'accounts'
  CHECK (audience IN ('accounts', 'gakumastool'));

CREATE INDEX sessions_audience_expires_at_idx
  ON sessions(audience, expires_at);

CREATE TABLE oauth_login_attempts (
  state_hash TEXT PRIMARY KEY,
  code_verifier TEXT NOT NULL CHECK (length(code_verifier) BETWEEN 43 AND 128),
  nonce TEXT NOT NULL CHECK (length(nonce) BETWEEN 16 AND 255),
  return_path TEXT NOT NULL CHECK (length(return_path) BETWEEN 1 AND 512),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  CHECK (expires_at > created_at)
);

CREATE INDEX oauth_login_attempts_expires_at_idx
  ON oauth_login_attempts(expires_at);

CREATE TABLE login_handoffs (
  code_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  return_path TEXT NOT NULL CHECK (length(return_path) BETWEEN 1 AND 512),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  CHECK (expires_at > created_at)
);

CREATE INDEX login_handoffs_expires_at_idx
  ON login_handoffs(expires_at);
