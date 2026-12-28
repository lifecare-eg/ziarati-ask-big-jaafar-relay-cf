CREATE TABLE IF NOT EXISTS pairing_codes (
  code_hash TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE TABLE IF NOT EXISTS devices (
  token_hash TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE TABLE IF NOT EXISTS questions (
  id TEXT PRIMARY KEY,
  device_hash TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  sanitized_text TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('queued','answered','failed')),
  answer TEXT,
  failure_reason TEXT,
  created_at INTEGER NOT NULL,
  answered_at INTEGER,
  expires_at INTEGER NOT NULL,
  UNIQUE(device_hash, idempotency_key)
);
CREATE INDEX IF NOT EXISTS questions_status_created ON questions(status, created_at);
CREATE INDEX IF NOT EXISTS questions_expires ON questions(expires_at);
