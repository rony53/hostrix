-- +goose Up
-- One-time sign-in links an administrator or reseller makes for a customer (billing systems).
CREATE TABLE login_links (
    token_hash TEXT PRIMARY KEY,                       -- sha256 of the secret in the link
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TEXT NOT NULL
) STRICT;

-- Disk and bandwidth use. resource_usage already holds one row per account and day.
ALTER TABLE resource_usage ADD COLUMN files_bytes     INTEGER NOT NULL DEFAULT 0;
ALTER TABLE resource_usage ADD COLUMN mail_bytes      INTEGER NOT NULL DEFAULT 0;  -- part of files_bytes
ALTER TABLE resource_usage ADD COLUMN db_bytes        INTEGER NOT NULL DEFAULT 0;
ALTER TABLE resource_usage ADD COLUMN bandwidth_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE resource_usage ADD COLUMN measured_at     TEXT;                       -- disk figures; NULL = not measured that day

-- How far each web server access log has been counted. Kept when a domain is removed, so a new
-- owner of the same name is not charged for the old traffic.
CREATE TABLE usage_log_cursors (
    domain TEXT PRIMARY KEY,
    head   TEXT NOT NULL,       -- hash of the first line: tells a rotated file from the counted one
    offset INTEGER NOT NULL
) STRICT;

-- +goose Down
DROP TABLE usage_log_cursors;
DROP TABLE login_links;
ALTER TABLE resource_usage DROP COLUMN files_bytes;
ALTER TABLE resource_usage DROP COLUMN mail_bytes;
ALTER TABLE resource_usage DROP COLUMN db_bytes;
ALTER TABLE resource_usage DROP COLUMN bandwidth_bytes;
ALTER TABLE resource_usage DROP COLUMN measured_at;
