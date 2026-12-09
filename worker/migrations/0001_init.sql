-- XSILENT Key Panel database schema (Cloudflare D1 / SQLite)
CREATE TABLE IF NOT EXISTS keys (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  license_key   TEXT UNIQUE NOT NULL,
  note          TEXT NOT NULL DEFAULT '',
  status        TEXT NOT NULL DEFAULT 'active',   -- active | blocked
  max_devices   INTEGER NOT NULL DEFAULT 1,
  created_at    INTEGER NOT NULL,                 -- epoch seconds (UTC)
  expiry_ts     INTEGER NOT NULL,                 -- epoch seconds (UTC); 4102444799 = 2099-12-31 23:59:59 UTC
  last_used_at  INTEGER
);

CREATE TABLE IF NOT EXISTS key_devices (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  key_id     INTEGER NOT NULL REFERENCES keys(id),
  serial     TEXT NOT NULL,
  first_seen INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  UNIQUE (key_id, serial)
);

CREATE INDEX IF NOT EXISTS idx_keys_license ON keys (license_key);
CREATE INDEX IF NOT EXISTS idx_devices_key ON key_devices (key_id);
