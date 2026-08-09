ALTER TABLE sessions ADD COLUMN session_group_id TEXT;

UPDATE sessions
SET session_group_id = token_hash
WHERE session_group_id IS NULL;

CREATE INDEX sessions_user_group_idx
  ON sessions(user_id, session_group_id);

ALTER TABLE login_handoffs ADD COLUMN session_group_id TEXT;

UPDATE login_handoffs
SET session_group_id = code_hash
WHERE session_group_id IS NULL;
