-- +goose Up
-- audit.db: append-only audit trail, separate file so heavy write volume never blocks panel.db.
-- The API opens it with a writer that only INSERTs; triggers below block UPDATE/DELETE at the SQL level
-- (a root/DB-file-level attacker can still tamper; mitigated by the hash chain + off-box shipping, see security-model).
CREATE TABLE audit_log (
    id            INTEGER PRIMARY KEY,
    at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    actor_id      INTEGER,                      -- user performing the action (no FK: survives user deletion)
    actor_name    TEXT NOT NULL,
    impersonator_id INTEGER,                    -- set when an admin/reseller acts "as" actor
    ip            TEXT,
    action        TEXT NOT NULL,                -- e.g. 'domain.create', 'auth.login.fail'
    target_type   TEXT,
    target_id     TEXT,
    outcome       TEXT NOT NULL CHECK (outcome IN ('success','denied','error')),
    detail        TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(detail)),  -- never contains secrets (redacted by writer)
    prev_hash     TEXT NOT NULL,                -- hash chain: sha256(prev_hash || canonical(row))
    row_hash      TEXT NOT NULL
) STRICT;
CREATE INDEX idx_audit_at     ON audit_log(at);
CREATE INDEX idx_audit_actor  ON audit_log(actor_id, at);
CREATE INDEX idx_audit_action ON audit_log(action, at);

-- +goose StatementBegin
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS audit_log;
