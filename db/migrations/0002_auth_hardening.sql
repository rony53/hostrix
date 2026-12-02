-- +goose Up
-- Phase 2: TOTP replay protection (a code may be used once) and per-token scope default.
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN password_changed_at TEXT;

-- +goose Down
-- SQLite DROP COLUMN (3.35+). Dev databases only.
ALTER TABLE users DROP COLUMN password_changed_at;
ALTER TABLE users DROP COLUMN totp_last_step;
