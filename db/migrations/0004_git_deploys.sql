-- +goose Up
-- Phase 6: Git deployments. AUTOINCREMENT: an id is never reused, because ~/.hostrix-git-<id> outlives the row.
CREATE TABLE git_deploys (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    repo         TEXT NOT NULL,
    branch       TEXT NOT NULL,
    dir          TEXT NOT NULL,                      -- relative to home
    auto_deploy  INTEGER NOT NULL DEFAULT 1 CHECK (auto_deploy IN (0,1)),
    public_key   TEXT NOT NULL,
    key_enc      BLOB NOT NULL,
    secret_enc   BLOB NOT NULL,                      -- webhook secret
    status       TEXT NOT NULL DEFAULT 'never' CHECK (status IN ('never','running','ok','failed')),
    commit_info  TEXT NOT NULL DEFAULT '',
    output       TEXT NOT NULL DEFAULT '',
    deployed_at  TEXT,
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (user_id, dir)
) STRICT;

-- +goose Down
DROP TABLE git_deploys;
