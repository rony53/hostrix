-- +goose Up
-- Automatic replies and spam settings. They belong to an address or a domain, which may be a
-- forwarder without a mailbox; the older autoresponders table (never used) is left alone.
CREATE TABLE mail_replies (
    domain_id     INTEGER NOT NULL REFERENCES mail_domains(domain_id) ON DELETE CASCADE,
    local_part    TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('autoresponder','vacation')),
    subject       TEXT NOT NULL,
    body          TEXT NOT NULL,
    starts_on     TEXT NOT NULL DEFAULT '',
    ends_on       TEXT NOT NULL DEFAULT '',
    interval_days INTEGER NOT NULL,
    PRIMARY KEY (domain_id, local_part, kind)
) STRICT, WITHOUT ROWID;

CREATE TABLE mail_spam (
    domain_id INTEGER PRIMARY KEY REFERENCES mail_domains(domain_id) ON DELETE CASCADE,
    action    TEXT NOT NULL CHECK (action IN ('off','junk','delete')),
    level     INTEGER NOT NULL,
    allow     TEXT NOT NULL CHECK (json_valid(allow)),
    block     TEXT NOT NULL CHECK (json_valid(block))
) STRICT;

ALTER TABLE mailing_lists ADD COLUMN restricted INTEGER NOT NULL DEFAULT 1 CHECK (restricted IN (0,1));

-- +goose Down
ALTER TABLE mailing_lists DROP COLUMN restricted;
DROP TABLE mail_spam;
DROP TABLE mail_replies;
