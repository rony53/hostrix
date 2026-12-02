-- +goose Up
-- Hostrix panel database (panel.db). SQLite >= 3.37 (STRICT tables).
-- Connection pragmas (set by the store package on every connection, not here):
--   PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;
--   PRAGMA synchronous=NORMAL; PRAGMA trusted_schema=OFF;
-- Conventions: ids INTEGER PRIMARY KEY; timestamps = UTC ISO-8601 text;
-- booleans = INTEGER 0/1; secrets = BLOB ciphertext (AES-256-GCM envelope, see crypto pkg);
-- *_hash = one-way hashes only (argon2id for passwords, SHA-256 for high-entropy tokens).

------------------------------------------------------------------------------------------------
-- 1. Core: settings, accounts, packages, auth
------------------------------------------------------------------------------------------------
CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    is_secret  INTEGER NOT NULL DEFAULT 0 CHECK (is_secret IN (0,1)),  -- if 1, value is base64 ciphertext
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
) STRICT;

CREATE TABLE users (
    id             INTEGER PRIMARY KEY,
    username       TEXT NOT NULL UNIQUE
                   CHECK (length(username) BETWEEN 3 AND 24 AND username GLOB '[a-z]*' AND username NOT GLOB '*[^a-z0-9]*'),
    email          TEXT NOT NULL CHECK (instr(email,'@') > 1),
    password_hash  TEXT NOT NULL,                       -- argon2id PHC string
    role           TEXT NOT NULL CHECK (role IN ('admin','reseller','user')),
    parent_id      INTEGER REFERENCES users(id) ON DELETE RESTRICT,  -- owning reseller/admin; NULL only for the first admin
    package_id     INTEGER REFERENCES packages(id) ON DELETE RESTRICT,
    status         TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','pending_delete')),
    suspend_reason TEXT,
    linux_user     TEXT UNIQUE,                         -- system account name; NULL for admins without hosting
    uid            INTEGER UNIQUE,
    gid            INTEGER UNIQUE,
    shell_access   TEXT NOT NULL DEFAULT 'none' CHECK (shell_access IN ('none','jailed')),
    locale         TEXT NOT NULL DEFAULT 'en',
    timezone       TEXT NOT NULL DEFAULT 'UTC',
    totp_secret_enc BLOB,
    totp_enabled   INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0,1)),
    failed_logins  INTEGER NOT NULL DEFAULT 0,
    locked_until   TEXT,
    last_login_at  TEXT,
    created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    CHECK ((linux_user IS NULL) = (uid IS NULL))
) STRICT;
CREATE INDEX idx_users_parent ON users(parent_id);
CREATE INDEX idx_users_role   ON users(role);

CREATE TABLE reseller_limits (
    user_id          INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    max_accounts     INTEGER NOT NULL DEFAULT 0,   -- 0 = unlimited
    max_disk_mb      INTEGER NOT NULL DEFAULT 0,
    max_bandwidth_mb INTEGER NOT NULL DEFAULT 0,
    allow_overcommit INTEGER NOT NULL DEFAULT 0 CHECK (allow_overcommit IN (0,1)),
    can_manage_packages INTEGER NOT NULL DEFAULT 1 CHECK (can_manage_packages IN (0,1)),
    can_impersonate  INTEGER NOT NULL DEFAULT 1 CHECK (can_impersonate IN (0,1)),
    brand_name       TEXT,
    brand_logo_path  TEXT
) STRICT;

CREATE TABLE packages (
    id               INTEGER PRIMARY KEY,
    owner_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,  -- admin or reseller
    name             TEXT NOT NULL,
    disk_mb          INTEGER NOT NULL DEFAULT 1024,   -- 0 = unlimited for all numeric limits below
    bandwidth_mb     INTEGER NOT NULL DEFAULT 10240,
    inodes           INTEGER NOT NULL DEFAULT 200000,
    max_domains      INTEGER NOT NULL DEFAULT 1,
    max_subdomains   INTEGER NOT NULL DEFAULT 10,
    max_aliases      INTEGER NOT NULL DEFAULT 5,      -- parked/alias domains
    max_databases    INTEGER NOT NULL DEFAULT 5,
    max_mailboxes    INTEGER NOT NULL DEFAULT 10,
    max_forwarders   INTEGER NOT NULL DEFAULT 10,
    max_ftp          INTEGER NOT NULL DEFAULT 5,
    max_cron         INTEGER NOT NULL DEFAULT 5,
    max_apps         INTEGER NOT NULL DEFAULT 2,
    cpu_percent      INTEGER NOT NULL DEFAULT 100,    -- 100 = one core (CPUQuota)
    memory_mb        INTEGER NOT NULL DEFAULT 1024,   -- MemoryMax
    max_processes    INTEGER NOT NULL DEFAULT 200,    -- TasksMax
    io_weight        INTEGER NOT NULL DEFAULT 100 CHECK (io_weight BETWEEN 1 AND 10000),
    php_max_children INTEGER NOT NULL DEFAULT 8,
    mail_send_per_hour INTEGER NOT NULL DEFAULT 200,
    isolation        TEXT NOT NULL DEFAULT 'shared' CHECK (isolation IN ('shared','dedicated')),
    allow_shell      INTEGER NOT NULL DEFAULT 0 CHECK (allow_shell IN (0,1)),
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (owner_id, name)
) STRICT;

CREATE TABLE sessions (
    id_hash         TEXT PRIMARY KEY,                 -- sha256(session token); token only in cookie
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    impersonator_id INTEGER REFERENCES users(id) ON DELETE SET NULL,   -- set => "login as user"
    csrf_secret     TEXT NOT NULL,
    ip              TEXT NOT NULL,
    user_agent      TEXT NOT NULL DEFAULT '',
    mfa_passed      INTEGER NOT NULL DEFAULT 0 CHECK (mfa_passed IN (0,1)),
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    last_seen_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    expires_at      TEXT NOT NULL
) STRICT;
CREATE INDEX idx_sessions_user ON sessions(user_id);
CREATE INDEX idx_sessions_exp  ON sessions(expires_at);

CREATE TABLE api_tokens (
    id           INTEGER PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,                -- sha256 of 256-bit token; shown once at creation
    token_prefix TEXT NOT NULL,                       -- first 8 chars for identification in UI
    scopes       TEXT NOT NULL DEFAULT '[]',          -- JSON array of scope strings
    allowed_ips  TEXT NOT NULL DEFAULT '[]',          -- JSON array of CIDRs; empty = any
    expires_at   TEXT,
    last_used_at TEXT,
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    CHECK (json_valid(scopes) AND json_valid(allowed_ips))
) STRICT;
CREATE INDEX idx_api_tokens_user ON api_tokens(user_id);

CREATE TABLE recovery_codes (
    id        INTEGER PRIMARY KEY,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at   TEXT
) STRICT;
CREATE INDEX idx_recovery_user ON recovery_codes(user_id);

CREATE TABLE login_attempts (
    id         INTEGER PRIMARY KEY,
    username   TEXT NOT NULL,
    ip         TEXT NOT NULL,
    success    INTEGER NOT NULL CHECK (success IN (0,1)),
    at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
) STRICT;
CREATE INDEX idx_login_attempts_ip   ON login_attempts(ip, at);
CREATE INDEX idx_login_attempts_user ON login_attempts(username, at);

-- Async work tracked for UI/SSE and for crash recovery (agent actions that take time).
CREATE TABLE jobs (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,                        -- e.g. 'domain.apply', 'backup.run'
    user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,   -- owner of the resource
    actor_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,   -- who requested
    status      TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','succeeded','failed','canceled','rolled_back')),
    progress    INTEGER NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
    payload     TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(payload)),
    result      TEXT CHECK (result IS NULL OR json_valid(result)),
    error       TEXT,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    started_at  TEXT,
    finished_at TEXT
) STRICT;
CREATE INDEX idx_jobs_status ON jobs(status, created_at);
CREATE INDEX idx_jobs_user   ON jobs(user_id, created_at);

CREATE TABLE ip_addresses (
    id            INTEGER PRIMARY KEY,
    address       TEXT NOT NULL UNIQUE,
    family        INTEGER NOT NULL CHECK (family IN (4,6)),
    kind          TEXT NOT NULL DEFAULT 'shared' CHECK (kind IN ('shared','dedicated')),
    assigned_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,   -- only for dedicated
    is_primary    INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0,1)),
    rdns          TEXT,
    CHECK (kind = 'dedicated' OR assigned_user_id IS NULL)
) STRICT;

CREATE TABLE runtimes (                                 -- installed PHP/Node/Python versions (software manager)
    id        INTEGER PRIMARY KEY,
    kind      TEXT NOT NULL CHECK (kind IN ('php','node','python')),
    version   TEXT NOT NULL,
    installed INTEGER NOT NULL DEFAULT 0 CHECK (installed IN (0,1)),
    is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0,1)),
    UNIQUE (kind, version)
) STRICT;

CREATE TABLE webhooks (
    id          INTEGER PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    url         TEXT NOT NULL CHECK (url LIKE 'https://%'),
    secret_enc  BLOB NOT NULL,                        -- HMAC-SHA256 signing secret
    events      TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(events)),
    enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
) STRICT;

CREATE TABLE webhook_deliveries (
    id          INTEGER PRIMARY KEY,
    webhook_id  INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    event       TEXT NOT NULL,
    status_code INTEGER,
    attempt     INTEGER NOT NULL DEFAULT 1,
    next_retry_at TEXT,
    delivered_at TEXT,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
) STRICT;

CREATE TABLE resource_usage (                           -- daily rollup; high-frequency data lives in memory/rrd
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    day          TEXT NOT NULL,                       -- YYYY-MM-DD
    disk_mb      INTEGER NOT NULL DEFAULT 0,
    inodes       INTEGER NOT NULL DEFAULT 0,
    bandwidth_mb INTEGER NOT NULL DEFAULT 0,
    mail_sent    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, day)
) STRICT, WITHOUT ROWID;

------------------------------------------------------------------------------------------------
-- 2. Domains, redirects, PHP, protection
------------------------------------------------------------------------------------------------
CREATE TABLE domains (
    id               INTEGER PRIMARY KEY,
    user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name             TEXT NOT NULL UNIQUE CHECK (name = lower(name) AND length(name) <= 253),
    type             TEXT NOT NULL CHECK (type IN ('primary','addon','subdomain','alias')),
    parent_id        INTEGER REFERENCES domains(id) ON DELETE CASCADE,   -- subdomain -> parent; alias -> target domain
    docroot          TEXT NOT NULL,                   -- relative to home, validated; never absolute
    php_version      TEXT,                            -- NULL = static only
    ip_id            INTEGER REFERENCES ip_addresses(id) ON DELETE SET NULL,
    force_https      INTEGER NOT NULL DEFAULT 0 CHECK (force_https IN (0,1)),
    www_mode         TEXT NOT NULL DEFAULT 'none' CHECK (www_mode IN ('none','add_www','strip_www')),
    hotlink_enabled  INTEGER NOT NULL DEFAULT 0 CHECK (hotlink_enabled IN (0,1)),
    hotlink_allowed  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(hotlink_allowed)),
    hotlink_extensions TEXT NOT NULL DEFAULT 'jpg,jpeg,png,gif,webp,mp4',
    waf_enabled      INTEGER NOT NULL DEFAULT 0 CHECK (waf_enabled IN (0,1)),
    status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','suspended','error','deleting')),
    status_detail    TEXT,
    config_hash      TEXT,                            -- hash of last applied generated config (incremental reconcile)
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    CHECK (type IN ('primary','addon') OR parent_id IS NOT NULL)
) STRICT;
CREATE INDEX idx_domains_user   ON domains(user_id);
CREATE INDEX idx_domains_parent ON domains(parent_id);

CREATE TABLE domain_redirects (
    id          INTEGER PRIMARY KEY,
    domain_id   INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    source_path TEXT NOT NULL DEFAULT '/',            -- '/' = whole domain
    target_url  TEXT NOT NULL CHECK (target_url LIKE 'http://%' OR target_url LIKE 'https://%'),
    code        INTEGER NOT NULL DEFAULT 301 CHECK (code IN (301,302,307,308)),
    keep_path   INTEGER NOT NULL DEFAULT 1 CHECK (keep_path IN (0,1)),
    UNIQUE (domain_id, source_path)
) STRICT;

CREATE TABLE domain_php_settings (
    domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    key       TEXT NOT NULL,                          -- allowlisted ini keys only (validated in code)
    value     TEXT NOT NULL,
    PRIMARY KEY (domain_id, key)
) STRICT, WITHOUT ROWID;

CREATE TABLE domain_error_pages (
    domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    code      INTEGER NOT NULL CHECK (code IN (400,401,403,404,500,502,503)),
    path      TEXT NOT NULL,                          -- file inside docroot
    PRIMARY KEY (domain_id, code)
) STRICT, WITHOUT ROWID;

CREATE TABLE protected_dirs (
    id        INTEGER PRIMARY KEY,
    domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    path      TEXT NOT NULL,                          -- relative to docroot
    realm     TEXT NOT NULL DEFAULT 'Restricted',
    UNIQUE (domain_id, path)
) STRICT;

CREATE TABLE protected_dir_users (
    id             INTEGER PRIMARY KEY,
    protected_dir_id INTEGER NOT NULL REFERENCES protected_dirs(id) ON DELETE CASCADE,
    username       TEXT NOT NULL,
    password_hash  TEXT NOT NULL,                     -- bcrypt/argon2 compatible with nginx auth_basic (crypt format)
    UNIQUE (protected_dir_id, username)
) STRICT;

------------------------------------------------------------------------------------------------
-- 3. SSL / ACME
------------------------------------------------------------------------------------------------
CREATE TABLE acme_accounts (
    id           INTEGER PRIMARY KEY,
    directory_url TEXT NOT NULL,
    email        TEXT NOT NULL,
    key_enc      BLOB NOT NULL,
    registration TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(registration)),
    UNIQUE (directory_url, email)
) STRICT;

CREATE TABLE certificates (
    id            INTEGER PRIMARY KEY,
    domain_id     INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    type          TEXT NOT NULL CHECK (type IN ('letsencrypt','custom','selfsigned')),
    challenge     TEXT CHECK (challenge IN ('http-01','dns-01')),
    is_wildcard   INTEGER NOT NULL DEFAULT 0 CHECK (is_wildcard IN (0,1)),
    sans          TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(sans)),
    cert_pem      TEXT NOT NULL,                      -- public chain; private key stored encrypted
    key_enc       BLOB NOT NULL,
    not_before    TEXT NOT NULL,
    not_after     TEXT NOT NULL,
    auto_renew    INTEGER NOT NULL DEFAULT 1 CHECK (auto_renew IN (0,1)),
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('pending','active','expired','failed','revoked')),
    last_error    TEXT,
    acme_account_id INTEGER REFERENCES acme_accounts(id) ON DELETE SET NULL,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
) STRICT;
CREATE INDEX idx_certs_domain ON certificates(domain_id);
CREATE INDEX idx_certs_expiry ON certificates(not_after) WHERE auto_renew = 1;

------------------------------------------------------------------------------------------------
-- 4. DNS (PowerDNS gsqlite3 projection is generated from these tables)
------------------------------------------------------------------------------------------------
CREATE TABLE dns_templates (
    id       INTEGER PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name     TEXT NOT NULL,
    is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0,1)),
    UNIQUE (owner_id, name)
) STRICT;

CREATE TABLE dns_template_records (
    id          INTEGER PRIMARY KEY,
    template_id INTEGER NOT NULL REFERENCES dns_templates(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,                        -- may contain {{domain}} / {{ip}} placeholders
    type        TEXT NOT NULL CHECK (type IN ('A','AAAA','CNAME','MX','TXT','SRV','CAA','NS')),
    content     TEXT NOT NULL,
    ttl         INTEGER NOT NULL DEFAULT 3600,
    priority    INTEGER
) STRICT;

CREATE TABLE dns_zones (
    id             INTEGER PRIMARY KEY,
    domain_id      INTEGER NOT NULL UNIQUE REFERENCES domains(id) ON DELETE CASCADE,
    name           TEXT NOT NULL UNIQUE,
    serial         INTEGER NOT NULL DEFAULT 1,
    dnssec_enabled INTEGER NOT NULL DEFAULT 0 CHECK (dnssec_enabled IN (0,1)),
    ds_records     TEXT,                              -- shown to user for registrar
    template_id    INTEGER REFERENCES dns_templates(id) ON DELETE SET NULL
) STRICT;

CREATE TABLE dns_records (
    id         INTEGER PRIMARY KEY,
    zone_id    INTEGER NOT NULL REFERENCES dns_zones(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,                         -- fully qualified, lowercase
    type       TEXT NOT NULL CHECK (type IN ('A','AAAA','CNAME','MX','TXT','SRV','CAA','NS','SOA')),
    content    TEXT NOT NULL,
    ttl        INTEGER NOT NULL DEFAULT 3600 CHECK (ttl BETWEEN 60 AND 604800),
    priority   INTEGER,
    managed_by TEXT NOT NULL DEFAULT 'user' CHECK (managed_by IN ('user','system')),  -- system = SPF/DKIM/DMARC/ACME/mail
    system_tag TEXT,                                  -- e.g. 'mail.spf','mail.dkim','acme.challenge'
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
) STRICT;
CREATE INDEX idx_dns_records_zone ON dns_records(zone_id, name, type);

CREATE TABLE dns_cluster_nodes (
    id        INTEGER PRIMARY KEY,
    hostname  TEXT NOT NULL UNIQUE,
    address   TEXT NOT NULL,
    role      TEXT NOT NULL CHECK (role IN ('secondary','primary')),
    tsig_name TEXT,
    tsig_key_enc BLOB,
    enabled   INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1))
) STRICT;

------------------------------------------------------------------------------------------------
-- 5. MariaDB management
------------------------------------------------------------------------------------------------
CREATE TABLE db_databases (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name       TEXT NOT NULL UNIQUE,                  -- prefixed with account name: <acct>_<name>
    size_bytes INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
) STRICT;

CREATE TABLE db_users (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name       TEXT NOT NULL UNIQUE,                  -- <acct>_<name>, max 32 chars (MariaDB limit enforced in code)
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
) STRICT;                                             -- password is never stored (set via agent only)

CREATE TABLE db_grants (
    db_user_id  INTEGER NOT NULL REFERENCES db_users(id) ON DELETE CASCADE,
    database_id INTEGER NOT NULL REFERENCES db_databases(id) ON DELETE CASCADE,
    privileges  TEXT NOT NULL DEFAULT 'ALL' CHECK (json_valid(privileges) OR privileges = 'ALL'),
    PRIMARY KEY (db_user_id, database_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE db_remote_hosts (
    id      INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    cidr    TEXT NOT NULL,
    UNIQUE (user_id, cidr)
) STRICT;

------------------------------------------------------------------------------------------------
-- 6. Node.js / Python application manager
------------------------------------------------------------------------------------------------
CREATE TABLE apps (
    id            INTEGER PRIMARY KEY,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain_id     INTEGER REFERENCES domains(id) ON DELETE SET NULL,
    name          TEXT NOT NULL CHECK (name GLOB '[a-z0-9]*' AND name NOT GLOB '*[^a-z0-9-]*'),
    kind          TEXT NOT NULL CHECK (kind IN ('node','python-wsgi','python-asgi')),
    runtime_version TEXT NOT NULL,
    app_root      TEXT NOT NULL,                      -- relative to home
    startup_file  TEXT NOT NULL,
    startup_args  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(startup_args)),  -- argv array, never a shell string
    port          INTEGER NOT NULL UNIQUE CHECK (port BETWEEN 1024 AND 65535),
    pkg_manager   TEXT NOT NULL DEFAULT 'npm' CHECK (pkg_manager IN ('npm','yarn','pnpm','pip')),
    mount_path    TEXT NOT NULL DEFAULT '/',
    status        TEXT NOT NULL DEFAULT 'stopped' CHECK (status IN ('stopped','starting','running','failed','deploying')),
    auto_restart  INTEGER NOT NULL DEFAULT 1 CHECK (auto_restart IN (0,1)),
    git_url       TEXT,
    git_branch    TEXT,
    deploy_key_enc BLOB,
    webhook_secret_enc BLOB,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (user_id, name)
) STRICT;

CREATE TABLE app_env_vars (
    app_id    INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    key       TEXT NOT NULL CHECK (key GLOB '[A-Z_]*' AND key NOT GLOB '*[^A-Z0-9_]*'),
    value_enc BLOB NOT NULL,
    PRIMARY KEY (app_id, key)
) STRICT, WITHOUT ROWID;

CREATE TABLE app_deployments (
    id          INTEGER PRIMARY KEY,
    app_id      INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    commit_sha  TEXT,
    trigger     TEXT NOT NULL CHECK (trigger IN ('manual','webhook','schedule')),
    status      TEXT NOT NULL CHECK (status IN ('running','succeeded','failed')),
    log_path    TEXT,
    started_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    finished_at TEXT
) STRICT;

CREATE TABLE app_installs (                              -- one-click installers (WordPress, Laravel, ...)
    id        INTEGER PRIMARY KEY,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    kind      TEXT NOT NULL,
    version   TEXT,
    path      TEXT NOT NULL DEFAULT '/',
    is_staging INTEGER NOT NULL DEFAULT 0 CHECK (is_staging IN (0,1)),
    source_install_id INTEGER REFERENCES app_installs(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
) STRICT;

------------------------------------------------------------------------------------------------
-- 7. Email
------------------------------------------------------------------------------------------------
CREATE TABLE mail_domains (
    domain_id      INTEGER PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
    enabled        INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    dkim_selector  TEXT NOT NULL DEFAULT 'hostrix',
    dkim_key_enc   BLOB,
    dkim_public    TEXT,
    catchall_target TEXT,
    max_send_per_hour INTEGER
) STRICT;

CREATE TABLE mailboxes (
    id            INTEGER PRIMARY KEY,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain_id     INTEGER NOT NULL REFERENCES mail_domains(domain_id) ON DELETE CASCADE,
    local_part    TEXT NOT NULL CHECK (local_part = lower(local_part) AND length(local_part) BETWEEN 1 AND 64),
    password_hash TEXT NOT NULL,                      -- dovecot-compatible ARGON2ID
    quota_mb      INTEGER NOT NULL DEFAULT 1024,      -- 0 = limited only by account disk quota
    send_per_hour INTEGER,
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (domain_id, local_part)
) STRICT;

CREATE TABLE mail_aliases (
    id          INTEGER PRIMARY KEY,
    domain_id   INTEGER NOT NULL REFERENCES mail_domains(domain_id) ON DELETE CASCADE,
    source      TEXT NOT NULL,                        -- local part, or '*' for catch-all
    destination TEXT NOT NULL,                        -- local mailbox or external address
    kind        TEXT NOT NULL DEFAULT 'alias' CHECK (kind IN ('alias','forwarder','catchall')),
    keep_copy   INTEGER NOT NULL DEFAULT 1 CHECK (keep_copy IN (0,1)),
    UNIQUE (domain_id, source, destination)
) STRICT;

CREATE TABLE autoresponders (
    id         INTEGER PRIMARY KEY,
    mailbox_id INTEGER NOT NULL UNIQUE REFERENCES mailboxes(id) ON DELETE CASCADE,
    subject    TEXT NOT NULL,
    body       TEXT NOT NULL,
    starts_at  TEXT,
    ends_at    TEXT,
    interval_hours INTEGER NOT NULL DEFAULT 24,
    enabled    INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1))
) STRICT;

CREATE TABLE mailing_lists (
    id        INTEGER PRIMARY KEY,
    domain_id INTEGER NOT NULL REFERENCES mail_domains(domain_id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    owner_email TEXT NOT NULL,
    UNIQUE (domain_id, name)
) STRICT;

CREATE TABLE mailing_list_members (
    list_id INTEGER NOT NULL REFERENCES mailing_lists(id) ON DELETE CASCADE,
    email   TEXT NOT NULL,
    PRIMARY KEY (list_id, email)
) STRICT, WITHOUT ROWID;

------------------------------------------------------------------------------------------------
-- 8. FTP / SSH
------------------------------------------------------------------------------------------------
CREATE TABLE ftp_accounts (
    id            INTEGER PRIMARY KEY,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    username      TEXT NOT NULL UNIQUE,               -- <acct>_<name>
    password_hash TEXT NOT NULL,
    home_subdir   TEXT NOT NULL DEFAULT 'public_html',-- jail root relative to home
    quota_mb      INTEGER NOT NULL DEFAULT 0,
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
) STRICT;

CREATE TABLE ssh_keys (
    id          INTEGER PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label       TEXT NOT NULL,
    public_key  TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    authorized  INTEGER NOT NULL DEFAULT 1 CHECK (authorized IN (0,1)),
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (user_id, fingerprint)
) STRICT;

------------------------------------------------------------------------------------------------
-- 9. Backups and cron
------------------------------------------------------------------------------------------------
CREATE TABLE backup_destinations (
    id         INTEGER PRIMARY KEY,
    owner_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,   -- admin (server-wide) or user
    name       TEXT NOT NULL,
    type       TEXT NOT NULL CHECK (type IN ('local','sftp','s3')),
    config_enc BLOB NOT NULL,                         -- JSON incl. credentials, encrypted
    restic_password_enc BLOB NOT NULL,
    UNIQUE (owner_id, name)
) STRICT;

CREATE TABLE backup_schedules (
    id             INTEGER PRIMARY KEY,
    user_id        INTEGER REFERENCES users(id) ON DELETE CASCADE,        -- NULL = server-wide config backup
    destination_id INTEGER NOT NULL REFERENCES backup_destinations(id) ON DELETE CASCADE,
    scope          TEXT NOT NULL DEFAULT '["files","databases","email"]' CHECK (json_valid(scope)),
    cron_expr      TEXT NOT NULL,
    retention      TEXT NOT NULL DEFAULT '{"keep_daily":7,"keep_weekly":4,"keep_monthly":3}' CHECK (json_valid(retention)),
    enabled        INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    next_run_at    TEXT
) STRICT;

CREATE TABLE backup_runs (
    id            INTEGER PRIMARY KEY,
    schedule_id   INTEGER REFERENCES backup_schedules(id) ON DELETE SET NULL,
    user_id       INTEGER REFERENCES users(id) ON DELETE CASCADE,
    destination_id INTEGER REFERENCES backup_destinations(id) ON DELETE SET NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('scheduled','manual','pre-restore')),
    scope         TEXT NOT NULL CHECK (json_valid(scope)),
    snapshot_id   TEXT,
    size_bytes    INTEGER,
    status        TEXT NOT NULL CHECK (status IN ('running','succeeded','failed')),
    error         TEXT,
    started_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    finished_at   TEXT
) STRICT;
CREATE INDEX idx_backup_runs_user ON backup_runs(user_id, started_at);

CREATE TABLE cron_jobs (
    id        INTEGER PRIMARY KEY,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    schedule  TEXT NOT NULL,                          -- 5-field cron, validated; min interval enforced by package
    command   TEXT NOT NULL,                          -- stored as text; executed by systemd timer as the tenant uid inside their slice
    enabled   INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    last_run_at TEXT,
    last_status INTEGER
) STRICT;
CREATE INDEX idx_cron_user ON cron_jobs(user_id);

------------------------------------------------------------------------------------------------
-- 10. Security (admin)
------------------------------------------------------------------------------------------------
CREATE TABLE firewall_rules (
    id        INTEGER PRIMARY KEY,
    position  INTEGER NOT NULL,
    action    TEXT NOT NULL CHECK (action IN ('allow','deny')),
    direction TEXT NOT NULL DEFAULT 'in' CHECK (direction IN ('in','out')),
    protocol  TEXT NOT NULL CHECK (protocol IN ('tcp','udp','icmp','any')),
    port_from INTEGER CHECK (port_from BETWEEN 1 AND 65535),
    port_to   INTEGER CHECK (port_to BETWEEN 1 AND 65535),
    source    TEXT,                                   -- CIDR or NULL = any
    comment   TEXT,
    is_system INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0,1)),   -- installer-managed, not deletable
    UNIQUE (position)
) STRICT;

CREATE TABLE ip_blocks (
    id         INTEGER PRIMARY KEY,
    cidr       TEXT NOT NULL UNIQUE,
    reason     TEXT,
    source     TEXT NOT NULL DEFAULT 'manual' CHECK (source IN ('manual','fail2ban','bruteforce')),
    user_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,   -- per-user (their sites only) or NULL = server-wide
    expires_at TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
) STRICT;

CREATE TABLE malware_scans (
    id          INTEGER PRIMARY KEY,
    user_id     INTEGER REFERENCES users(id) ON DELETE CASCADE,
    status      TEXT NOT NULL CHECK (status IN ('running','clean','infected','failed')),
    findings    TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(findings)),
    started_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    finished_at TEXT
) STRICT;

------------------------------------------------------------------------------------------------
-- Seed data owned by migrations (no credentials here; the installer creates the admin user).
------------------------------------------------------------------------------------------------
INSERT INTO settings(key,value) VALUES
  ('panel.hostname',''),
  ('panel.admin_port','2087'),
  ('panel.user_port','2083'),
  ('session.ttl_minutes','720'),
  ('auth.max_failed_logins','5'),
  ('auth.lockout_minutes','15'),
  ('brand.name','Hostrix'),
  ('uid.next','10000');

-- +goose Down
-- Forward-only in production. Down exists for development databases.
DROP TABLE IF EXISTS malware_scans;       DROP TABLE IF EXISTS ip_blocks;        DROP TABLE IF EXISTS firewall_rules;
DROP TABLE IF EXISTS cron_jobs;           DROP TABLE IF EXISTS backup_runs;      DROP TABLE IF EXISTS backup_schedules;
DROP TABLE IF EXISTS backup_destinations; DROP TABLE IF EXISTS ssh_keys;         DROP TABLE IF EXISTS ftp_accounts;
DROP TABLE IF EXISTS mailing_list_members;DROP TABLE IF EXISTS mailing_lists;    DROP TABLE IF EXISTS autoresponders;
DROP TABLE IF EXISTS mail_aliases;        DROP TABLE IF EXISTS mailboxes;        DROP TABLE IF EXISTS mail_domains;
DROP TABLE IF EXISTS app_installs;        DROP TABLE IF EXISTS app_deployments;  DROP TABLE IF EXISTS app_env_vars;
DROP TABLE IF EXISTS apps;                DROP TABLE IF EXISTS db_remote_hosts;  DROP TABLE IF EXISTS db_grants;
DROP TABLE IF EXISTS db_users;            DROP TABLE IF EXISTS db_databases;     DROP TABLE IF EXISTS dns_cluster_nodes;
DROP TABLE IF EXISTS dns_records;         DROP TABLE IF EXISTS dns_zones;        DROP TABLE IF EXISTS dns_template_records;
DROP TABLE IF EXISTS dns_templates;       DROP TABLE IF EXISTS certificates;     DROP TABLE IF EXISTS acme_accounts;
DROP TABLE IF EXISTS protected_dir_users; DROP TABLE IF EXISTS protected_dirs;   DROP TABLE IF EXISTS domain_error_pages;
DROP TABLE IF EXISTS domain_php_settings; DROP TABLE IF EXISTS domain_redirects; DROP TABLE IF EXISTS domains;
DROP TABLE IF EXISTS resource_usage;      DROP TABLE IF EXISTS webhook_deliveries; DROP TABLE IF EXISTS webhooks;
DROP TABLE IF EXISTS runtimes;            DROP TABLE IF EXISTS ip_addresses;     DROP TABLE IF EXISTS jobs;
DROP TABLE IF EXISTS login_attempts;      DROP TABLE IF EXISTS recovery_codes;   DROP TABLE IF EXISTS api_tokens;
DROP TABLE IF EXISTS sessions;            DROP TABLE IF EXISTS packages;         DROP TABLE IF EXISTS reseller_limits;
DROP TABLE IF EXISTS users;               DROP TABLE IF EXISTS settings;
