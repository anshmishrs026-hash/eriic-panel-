-- Admin auth system: accounts + referral codes (owner-only referral se registration)
-- 0001 pehle apply hota hai, ye uske baad. Fresh deploy par dono automatically lag jayenge.

CREATE TABLE IF NOT EXISTS admins (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  salt          TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'admin',    -- owner | admin (pehla account owner banta hai)
  status        TEXT NOT NULL DEFAULT 'active',   -- active | blocked
  referral_code TEXT,                             -- jis referral code se account bana (owner ke liye NULL)
  created_at    INTEGER NOT NULL,
  last_login_at INTEGER
);

CREATE TABLE IF NOT EXISTS referrals (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  code       TEXT UNIQUE NOT NULL,
  note       TEXT NOT NULL DEFAULT '',
  created_by INTEGER NOT NULL REFERENCES admins(id),
  used_by    INTEGER REFERENCES admins(id),
  status     TEXT NOT NULL DEFAULT 'unused',      -- unused | used | revoked
  created_at INTEGER NOT NULL,
  used_at    INTEGER
);

CREATE INDEX IF NOT EXISTS idx_referrals_code ON referrals (code);
CREATE INDEX IF NOT EXISTS idx_admins_username ON admins (username);

-- Purani keys par creator tracking (0001 wali table ke liye)
ALTER TABLE keys ADD COLUMN created_by INTEGER;
