CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  domain TEXT NOT NULL,
  recipient TEXT NOT NULL,
  sender TEXT NOT NULL,
  subject TEXT NOT NULL DEFAULT '',
  otp_code TEXT,
  otp_confidence REAL DEFAULT 0,
  verification_links TEXT NOT NULL DEFAULT '[]',
  text_preview TEXT,
  matched_rule TEXT,
  consumed_at INTEGER,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_recipient_time
  ON messages (recipient, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_messages_expires_at
  ON messages (expires_at);

CREATE INDEX IF NOT EXISTS idx_messages_created_at
  ON messages (created_at DESC);

CREATE TABLE IF NOT EXISTS webhooks (
  id TEXT PRIMARY KEY,
  domain_pattern TEXT NOT NULL DEFAULT '*',
  recipient_prefix TEXT NOT NULL DEFAULT '*',
  target_url TEXT NOT NULL,
  secret TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id TEXT PRIMARY KEY,
  webhook_id TEXT NOT NULL,
  message_id TEXT NOT NULL,
  status_code INTEGER,
  attempt INTEGER NOT NULL DEFAULT 1,
  error TEXT,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (webhook_id) REFERENCES webhooks(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_deliveries_created_at
  ON webhook_deliveries (created_at);
