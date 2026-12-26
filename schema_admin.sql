-- 管理员界面扩展表（2026-12-25）
-- 仅新增，不改动既有 56 张表；可在 D1 幂等执行。

CREATE TABLE IF NOT EXISTS admin_audit_log (
  id          TEXT PRIMARY KEY NOT NULL,
  actor_id    TEXT NOT NULL,
  action      TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id   TEXT NOT NULL DEFAULT '',
  detail      TEXT,
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit_log(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_admin_audit_actor   ON admin_audit_log(actor_id);

CREATE TABLE IF NOT EXISTS admin_security (
  user_id      TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  level        TEXT NOT NULL DEFAULT 'super' CHECK (level IN ('super','operator')),
  totp_secret  TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0,1)),
  created_at   TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at   TEXT NOT NULL DEFAULT (datetime('now'))
);
