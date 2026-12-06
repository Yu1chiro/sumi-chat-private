-- Jalankan di Neon SQL Editor (sekali saja)

CREATE TABLE IF NOT EXISTS users (
  id           SERIAL PRIMARY KEY,
  username     VARCHAR(32) UNIQUE NOT NULL,
  pin_hash     TEXT NOT NULL,
  display_name VARCHAR(50) NOT NULL,
  role         VARCHAR(20) NOT NULL DEFAULT 'owner',   -- owner | assistant
  last_seen    TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS messages (
  id          SERIAL PRIMARY KEY,
  sender_id   INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  receiver_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  content     TEXT NOT NULL,
  status      VARCHAR(10) NOT NULL DEFAULT 'sent' CHECK (status IN ('sent','delivered','read')),
  read_at     TIMESTAMPTZ,
  edited_at   TIMESTAMPTZ,
  deleted_at  TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_messages_pair   ON messages (sender_id, receiver_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_messages_unread ON messages (receiver_id, status);

-- ===== Upgrade: reply & reaksi emoji (aman dijalankan ulang) =====
ALTER TABLE messages ADD COLUMN IF NOT EXISTS reply_to INT REFERENCES messages(id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS reactions (
  message_id INT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  user_id    INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  emoji      VARCHAR(16) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (message_id, user_id)
);