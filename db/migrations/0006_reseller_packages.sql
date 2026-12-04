-- +goose Up
-- Plans an administrator sells to resellers. A reseller with a package takes its limits from it, so
-- editing the package changes every reseller that has it.
CREATE TABLE reseller_packages (
    id                  INTEGER PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    max_accounts        INTEGER NOT NULL DEFAULT 0,   -- 0 = unlimited for all numeric limits
    max_disk_mb         INTEGER NOT NULL DEFAULT 0,
    max_bandwidth_mb    INTEGER NOT NULL DEFAULT 0,
    allow_overcommit    INTEGER NOT NULL DEFAULT 0 CHECK (allow_overcommit IN (0,1)),
    can_manage_packages INTEGER NOT NULL DEFAULT 1 CHECK (can_manage_packages IN (0,1)),
    can_impersonate     INTEGER NOT NULL DEFAULT 1 CHECK (can_impersonate IN (0,1)),
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
) STRICT;

ALTER TABLE reseller_limits ADD COLUMN reseller_package_id INTEGER REFERENCES reseller_packages(id) ON DELETE RESTRICT;

-- +goose Down
-- SQLite cannot drop a column that references another table: rebuild reseller_limits without it.
CREATE TABLE reseller_limits_old (
    user_id          INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    max_accounts     INTEGER NOT NULL DEFAULT 0,
    max_disk_mb      INTEGER NOT NULL DEFAULT 0,
    max_bandwidth_mb INTEGER NOT NULL DEFAULT 0,
    allow_overcommit INTEGER NOT NULL DEFAULT 0 CHECK (allow_overcommit IN (0,1)),
    can_manage_packages INTEGER NOT NULL DEFAULT 1 CHECK (can_manage_packages IN (0,1)),
    can_impersonate  INTEGER NOT NULL DEFAULT 1 CHECK (can_impersonate IN (0,1)),
    brand_name       TEXT,
    brand_logo_path  TEXT
) STRICT;
INSERT INTO reseller_limits_old SELECT user_id,max_accounts,max_disk_mb,max_bandwidth_mb,allow_overcommit,
    can_manage_packages,can_impersonate,brand_name,brand_logo_path FROM reseller_limits;
DROP TABLE reseller_limits;
ALTER TABLE reseller_limits_old RENAME TO reseller_limits;
DROP TABLE reseller_packages;
