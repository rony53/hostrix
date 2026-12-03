# Hostrix — Architecture (Phase 1 design)

Status: **DRAFT for approval** · License: AGPL-3.0-or-later · Name `Hostrix` is a placeholder (one global rename).

This document is the written design for the whole project. Companion docs:
[folder-structure.md](folder-structure.md) · [db-schema.md](db-schema.md) · [api-design.md](api-design.md) · [security-model.md](security-model.md).

---

## 1. Intent, goals, non-goals

**Intent.** An open-source, self-hosted web hosting control panel (cPanel/WHM/DirectAdmin class) that turns a fresh Linux VPS into a multi-tenant hosting server with one command, managed through a web UI.

**Goals**
1. Three roles: Admin, Reseller, User, with strict quota/ownership boundaries.
2. Strong privilege separation: unprivileged web/API process, tiny root agent with a fixed action whitelist.
3. Real tenant isolation: one Linux user per account, own PHP-FPM pool, cgroup limits, disk quota, no cross-account file access.
4. Every system change is idempotent, validated before it is applied, and rolled back on failure. The server is never left in a broken config.
5. Scales to 1,000+ accounts on one box.
6. Reuse battle-tested components (Nginx, PHP-FPM, MariaDB, PowerDNS, Postfix, Dovecot, Rspamd, Pure-FTPd, restic, nftables, Fail2ban, ClamAV, certbot-less ACME via `lego` library).

**Non-goals (v1)**
- Multi-server clustering of accounts (only DNS secondary/cluster NS is in scope).
- Windows/IIS, non-systemd distros, Apache as default (optional backend later).
- Billing/WHMCS-style provisioning (the REST API makes it possible; not built-in).

**Anti-goals (failure even if it "works")**
- Any path where user input becomes a shell string or an unvalidated path under root.
- A config change that can take Nginx/Postfix/DNS down for *other* tenants.
- Compromise of the API process yielding an arbitrary root shell.

---

## 2. Decisions

| Area | Decision | Why |
|---|---|---|
| Language | **Go** for API, agent, CLI | Static binaries (easy one-line install), no runtime in the root daemon, good stdlib for crypto/net/exec. |
| Panel DB | **SQLite** (WAL), pure-Go driver `modernc.org/sqlite` (no cgo) | Zero-ops, trivial backup, enough for 1,000+ accounts with a single-writer queue. Audit log in a **separate** SQLite file. |
| Frontend | React + Vite + TypeScript + Tailwind, embedded into the API binary (`go:embed`) | One artifact to ship; dark/light, responsive, i18n via `i18next`. |
| Panel listener | API serves **2087 (admin/reseller)** and **2083 (user)** itself, own TLS, **not behind Nginx** | A bad vhost can never lock out the admin. |
| Web server | Nginx; Apache/OpenLiteSpeed backend deferred | Simplest generated-vhost model; PHP via FPM. |
| API↔Agent | **Typed RPC over Unix socket** (Option 1, approved) | See §4. |
| Services read state from | Generated **projection** files/DBs (SQLite for Postfix/Dovecot/PowerDNS, files for Nginx/FPM) rebuilt by the agent from panel state | Services never touch the panel DB; projections are disposable and rebuildable (`reconcile`). |
| ACME | `go-acme/lego` library in the API; HTTP-01 + DNS-01 (PowerDNS native, plus provider hooks) | No certbot/python dependency. |
| Backups | restic (incremental, encrypted; local/SFTP/S3) | Battle-tested; dedup; one repo per account. |
| Auth | Argon2id, server-side sessions (cookie), TOTP, API tokens, rate limiting | See security-model.md. |
| OpenAPI | Spec-first (`openapi/openapi.yaml`), `oapi-codegen` for server stubs and TS client | Docs, CLI and UI stay in sync. |
| Migrations | `goose` with embedded SQL | Versioned, forward-only in production. |

---

## 3. Components

```
 Browser / panelctl / API client
        │  HTTPS 2087 (admin,reseller) / 2083 (user)
        ▼
┌─────────────────────────────────────────────┐
│ hostrix-api  (user: hostrix, NOT root)      │
│  HTTP router · authn/z · validation         │
│  scheduler (renewals, backups, stats)       │
│  job runner · webhook dispatcher            │
│  ACME client (lego) · SQLite (panel.db)     │
│  embedded React UI                          │
└───────────────┬─────────────────────────────┘
                │ Unix socket /run/hostrix/agent.sock  (0660 root:hostrix)
                │ SO_PEERCRED uid check + signed envelope
                ▼
┌─────────────────────────────────────────────┐
│ hostrix-agent (root, hardened systemd unit) │
│  action registry (compiled-in whitelist)    │
│  arg validators · template renderer         │
│  transaction engine (plan/apply/verify/     │
│   rollback) · safe exec (no shell)          │
│  privilege-dropping helpers (file manager,  │
│   cron, git, npm run as the *user*)         │
│  own append-only journal                    │
└───────┬───────┬───────┬───────┬───────┬─────┘
        ▼       ▼       ▼       ▼       ▼
     Nginx  PHP-FPM  MariaDB PowerDNS  Postfix/Dovecot/Rspamd/OpenDKIM
     nftables Fail2ban ClamAV Pure-FTPd/sshd restic systemd
```

| Binary | Runs as | Responsibility |
|---|---|---|
| `hostrix-api` | `hostrix` (uid system, no login, no sudo) | Everything user-facing; owns `panel.db`; never writes system config directly. |
| `hostrix-agent` | root (capability-bounded by systemd: see security-model §4) | Executes whitelisted actions only. |
| `hostrixctl` | invoker | Thin REST client (token auth). `hostrixctl local …` subcommands talk to the agent socket for recovery (root only): reset admin password, reconcile, doctor. |
| `hostrix-helper` (same binary as agent, re-exec'd) | the **tenant's** uid | File-manager ops, archive/extract, git, npm/composer/wp-cli. Privileges dropped *before* touching tenant data, so a path bug cannot reach other tenants or root-owned files. |

---

## 4. API ↔ Agent protocol (Option 1)

- Transport: Unix stream socket, length-prefixed JSON frames (JSON-RPC-2.0-shaped). Peer credential check via `SO_PEERCRED`: only uid `hostrix` (and root for `hostrixctl local`).
- Envelope: `{ id, action, args, actor{user_id,role,impersonator?}, ts, nonce, sig }`.
  `sig = HMAC-SHA256(agent.key, canonical(envelope))`. Replay window 30 s; nonces cached.
  *Honest scope:* the key is readable by the API user, so the signature does **not** defend against a compromised API. It defends against other local processes that reach the socket and against replay/tampering, and it makes the agent's journal attributable.
- Registry: each action is a Go type implementing
  ```go
  type Action interface {
      Name() string
      Validate(ctx, args) error      // strict schema + semantic checks (regex, ranges, ownership)
      Plan(ctx, args) (Plan, error)  // render files/commands into a staging area; no side effects
      Apply(ctx, Plan) error         // atomic writes + exec
      Verify(ctx, Plan) error        // e.g. `nginx -t`, `named-checkconf`, `postfix check`
      Rollback(ctx, Plan) error      // restore backups taken in Plan
  }
  ```
- Authorization in the agent: ownership/role rules are re-checked (e.g. a `user` actor can only touch resources whose linux_user matches). Because `actor` is asserted by the API this is defense-in-depth, not a boundary (flagged in security-model §2, risk R1).
- Long actions return a `job_id`; progress streamed back via the `jobs` table + SSE.
- Actions never accept: file paths from outside an allowlisted root, command names, command-line flags, or free-form config text. Free-form fields (PHP ini values, custom Nginx snippets, DNS TXT contents) pass through per-field grammars.

### Safe exec
A single `execx` package: `execx.Run(ctx, Cmd{Bin: knownBinary, Args: []string{...}, Env: minimal, Timeout, User})`. Binaries come from a compiled-in table (`nginx`, `systemctl`, `useradd`, `setquota`, `restic`, …) resolved to absolute paths at start-up. No `sh -c`. Linted in CI (forbid `os/exec` outside `execx`).

### Transaction engine (idempotent + rollback-safe)
1. Take a per-resource lock (`flock` on `/run/hostrix/locks/<kind>`).
2. Plan → render into `/var/lib/hostrix/staging/<txn>`.
3. Snapshot current targets (copy to `/var/lib/hostrix/rollback/<txn>`).
4. Apply with `write temp → fsync → rename` (atomic).
5. Verify (service config test). On failure → Rollback, reload service with the old config, return a structured error with the validator's output.
6. Reload (not restart) the service; if reload fails, rollback + reload again.
7. Journal entry (`/var/lib/hostrix/journal/*.jsonl`, append-only, `chattr +a`).

Idempotency: every action is "make the world match args". Re-running is a no-op. `hostrixctl local reconcile` rebuilds all generated files and projection DBs from `panel.db` (also the disaster-recovery path).

---

## 5. Tenant model and isolation

| Layer | Mechanism |
|---|---|
| Identity | Linux user `u_<name>`, uid 10000+ (allocated from `users.uid`), primary group same name. Home `/home/<name>` mode `0700`. |
| Web server access | `www-data` gets traverse-only POSIX ACL (`u:www-data:--x`) on home and `r-x` on each site's `domains/<domain>/public_html`; no group membership games. |
| PHP | One FPM pool per (account, PHP version): `user=group=<name>`, socket `/run/php/<ver>/<name>.sock` (`0660 name:www-data`), `open_basedir`, `disable_functions`, `upload_tmp_dir`/`session.save_path` inside home. |
| Resource limits | Per-account `hostrix-<name>.slice` (cgroups v2: `CPUQuota`, `MemoryMax`, `TasksMax`, `IOWeight`) applied to the user's Node/Python services, cron jobs, SSH sessions (`user-<uid>.slice` property). **PHP-FPM caveat:** a shared FPM master cannot be placed in per-tenant cgroups. Default `isolation=shared` uses pool limits (`pm.max_children`, `rlimit_*`, `request_terminate_timeout`). Package option `isolation=dedicated` runs a per-account FPM master as `hostrix-php@<ver>-<name>.service` inside the slice (costs ~10–20 MB RAM per account). |
| Disk | XFS project quotas or ext4 user/prj quotas; installer detects; if unavailable, accounting-only via scheduled `du` with a loud warning. Mailboxes live in the account's home so they count (see §7.7). |
| Inodes / procs | quota inode limits, `TasksMax`, `ulimit` via `pam_limits`/slice. |
| Network | Node/Python apps bind `127.0.0.1:<port>` from a per-account port range; nftables `meta skuid` rules stop one tenant connecting to another's app port directly (best effort; documented). |
| Shell | Default none. Optional jailed shell via `bubblewrap` profile; off by default (risk R7). |

---

## 6. Data flow examples

**Add a domain (user, UI)**
```
UI POST /api/v1/domains ─► API: authn (session+CSRF) → authz (role, quota) → validate
  → INSERT domains (status=pending) + jobs row ─► agent action domain.apply {domain_id…}
  → Plan: render nginx vhost + php pool + dns zone + (mail domain) ; Verify: nginx -t, php-fpm -t
  → Apply/reload ─► agent returns ok ─► API sets status=active, enqueues acme.issue job
  → ACME HTTP-01 via agent-served /.well-known path ─► cert stored ─► agent cert.install
  → SSE event ─► UI shows green padlock
```

**Mail delivery path**: Postfix (sqlite maps from `/var/lib/hostrix/projections/mail.db`) → Rspamd/OpenDKIM milters → Dovecot LMTP (uid of owning account via userdb) → `/home/<acct>/mail/<domain>/<box>`.

---

## 7. Module interface sketches

Each module = `internal/api/<module>` (HTTP + business rules) + `internal/agent/actions/<module>` (system effects) + DB tables + templates. Phases noted.

| # | Module | Agent actions (whitelist excerpt) | Key templates | Phase |
|---|---|---|---|---|
| 1 | Accounts/packages/resellers | `account.create/suspend/unsuspend/delete`, `account.apply_limits`, `quota.set` | slice drop-ins, PAM limits | 2 |
| 2 | Domains | `domain.apply/remove`, `redirect.apply`, `docroot.change`, `htpasswd.apply` | nginx vhost, error pages | 3 |
| 2b | PHP | `php.pool.apply`, `php.version.install` | php-fpm pool | 3 |
| 3 | SSL | `cert.install/remove`, `acme.http01.place` | nginx ssl snippet | 3 |
| 4 | DNS | `dns.zone.apply`, `dns.dnssec.toggle`, `dns.cluster.sync` | pdns gsqlite3 schema | 4 |
| 5 | MariaDB | `db.create/drop`, `dbuser.create/grant/passwd`, `db.dump/restore`, `db.sso.token` | — | 4 |
| 8 | File manager | `fs.*` executed in **helper as tenant uid** | — | 3 |
| 9 | FTP/SSH | `ftp.account.apply`, `sshkey.apply`, `shell.toggle` | pure-ftpd, sshd Match block | 4 |
| 7 | Mail | `mail.domain.apply`, `mailbox.apply`, `alias.apply`, `dkim.generate`, `queue.list/flush/delete` | postfix main/master, dovecot, rspamd | 5 |
| 6 | Node/Python | `app.service.apply`, `app.control`, `app.install_deps`, `app.git.deploy` | systemd unit, nginx proxy | 6 |
| 10 | Backups | `backup.run/restore` (restic in helper/agent), `backup.prune` | — | 6 |
| 11 | Security | `fw.apply`, `fail2ban.apply`, `waf.toggle`, `clamav.scan`, `ipblock.apply` | nftables, modsec/coraza | 7 |
| 12 | Server admin | `service.control`, `pkg.install/update`, `sys.hostname/timezone`, `ip.apply`, `panel.update` | — | 2/7 |
| 13 | Developer | OpenAPI, `hostrixctl`, webhooks, one-click installers, staging clone | — | 7 |

---

## 8. Platform support

| OS | Notes |
|---|---|
| Ubuntu 24.04 LTS (primary) | nginx, php (ondrej PPA for multi-version), mariadb, pdns, etc. |
| Debian 13 | same packages; sury.org PHP repo |
| AlmaLinux/Rocky 9+ | dnf, Remi PHP, SELinux contexts handled in templates (documented limitation until Phase 7) |

An OS abstraction layer (`internal/agent/platform`) maps package names, service names and paths; actions never hard-code distro paths.

---

## 9. Installer

`curl -sSL https://<host>/install.sh | bash` — the script is short and only: detects OS/arch, verifies it is a fresh system (refuses otherwise unless `--force`), downloads the release tarball + `SHA256SUMS` + detached **minisign** signature, verifies, then runs `hostrix-agent install` (Go code, testable) which installs packages, creates users/dirs, generates keys, writes units, issues a self-signed panel cert, creates the admin account with a random password, and prints URL + credentials once. Supports `--dry-run`. Risk: curl-to-bash trust (security-model R9).

---

## 10. Scalability

- Nginx vhosts: one file per domain in `conf.d/hostrix/`, reload batched/debounced (max 1 reload/2 s).
- PHP-FPM: `pm=ondemand` default.
- SQLite: WAL, `busy_timeout`, single-writer goroutine, read pool; audit and usage in separate files.
- Reconcile is incremental (hash per generated file).
- Targets: 1,000 accounts / 5,000 domains on 8 GB RAM in `shared` isolation. Validated by a load test in Phase 7.

---

## 11. Test strategy (summary; full plan Phase 7)

- Unit: validators, template renderers (golden files), action `Plan` (pure), path-jail helper, protocol framing.
- Integration: Docker/Vagrant Ubuntu 24.04, Debian 13, Alma 9 with systemd; each action executed for real, then re-run for idempotency, then fault-injected (invalid template → assert rollback and service still up).
- Security tests: fuzzing validators and path jail (symlink/TOCTOU cases), authz matrix test across the 3 roles for every endpoint.
- CI: GitHub Actions — lint (`golangci-lint`, forbid raw exec), unit, integration matrix, OpenAPI diff, web build, `govulncheck`, license check.

---

## 11b. Phase 2 deviations from this design (decided while building)

| Design said | Phase 2 reality | Why |
|---|---|---|
| Action interface with `Validate/Plan/Apply/Verify/Rollback` | Plain handler functions that decode strictly, validate, lock, and use a `txn.Tx` undo stack | Account actions have no "plan/verify" split worth an interface yet; the interface returns in Phase 3 where `Plan` = render config and `Verify` = `nginx -t`. The guarantees (validate-first, rollback, idempotent) are unchanged and tested. |
| `goose` migrations | Built-in embedded migrator reading the same goose-format files (Up section only) | No extra dependency; files stay goose-compatible. |
| Suspend = lock | Suspend = `usermod --expiredate 1` + kill processes | `usermod --unlock` refuses password-less accounts; expiry is reversible and blocks SSH keys via PAM. Web serving is disabled with the vhost in Phase 3. |
| `hostrixctl --insecure` | `--ca-file` pinning only | TLS verification is never disabled. |
| Agent `NoNewPrivileges=no` (security-model §4) | `NoNewPrivileges=yes` | No setuid binaries are needed: tenant-privilege helpers use `setuid()` directly. |
| `hostrixctl local reconcile` | Not yet | Nothing to reconcile before Phase 3 generates configs. |

## 11c. Phase 3 design (domains, web stack, SSL, file manager)

**Web stack.** Nginx serves one generated vhost per domain from `/etc/nginx/hostrix.d/<domain>.conf`, pulled in by
`/etc/nginx/conf.d/00-hostrix.conf` (global TLS cache, default catch-all servers that return 444 / reject unknown TLS SNI).
Each account gets one PHP-FPM pool per PHP version (`hostrix-u<uid>.conf`, `pm=ondemand`, own uid, `open_basedir`, own tmp/session dirs,
dangerous functions disabled). Per-domain PHP settings are passed as `PHP_VALUE` by the vhost, so they never cause pool reloads.

**One action, one transaction.** `domain.apply` takes the full desired `DomainSpec` and, under one lock: validates, grants ACLs, writes pool + htpasswd + vhost
atomically, runs `php-fpm -t` and `nginx -t`, and only then reloads. Any failure restores the previous files. The API stores desired state in SQLite first,
re-applies on every change, and reverts the DB row if the agent refuses (or marks the domain `error`; `POST /domains/{id}/sync` retries).

**Isolation of web access.** Homes stay `0700`. The web server gets traverse-only ACLs on the path to the docroot and read ACLs (with default entries) on the docroot.
Nginx uses `disable_symlinks if_not_owner from=$document_root`, so a tenant cannot publish a symlink to files they do not own.

**Certificates.** Self-signed on creation (HTTPS from the first minute), Let's Encrypt via ACME HTTP-01 (`x/crypto/acme`; challenge files in a shared webroot
that every vhost serves under `/.well-known/acme-challenge/`), or custom upload. Keys are encrypted in the DB (AES-GCM, bound to the row) and written root-only (0600) for nginx.
Renewal runs every 6 h for certificates with < 30 days left. A certificate is only removed after the vhost has been re-applied without it.

**File manager.** Every file operation runs in `hostrix-agent helper`, **re-executed as the tenant's uid** (no capabilities, no supplementary groups), using Go's `os.Root`
(kernel-enforced containment: `..`, absolute paths and symlinks cannot leave the home). Uploads are chunked (512 KiB) into a temp file next to the target and atomically committed;
deletes go to a per-account trash; archives/extraction skip links/devices, strip setuid, and enforce entry/size/ratio limits.

### Phase 3 deviations / decisions
| Item | Decision | Why |
|---|---|---|
| Editor | Monaco, bundled locally, lazy-loaded | CDN would violate the CSP; lazy loading keeps the app shell at ~200 KB. CSP allows inline *styles* (Monaco requirement), scripts stay `'self'`. |
| ACME | `golang.org/x/crypto/acme` instead of `lego` | No large dependency tree; HTTP-01 only for now (DNS-01/wildcards arrive with PowerDNS in Phase 4). |
| Long operations | Synchronous with a 2-minute cap | The job runner arrives in Phase 6; archive/extract/ACME fit the cap in practice. |
| Addon-domain ownership | **Not verified yet** | Needs DNS (Phase 4). Until then anyone with an addon quota can claim a name that is not already hosted here (R14). |
| htpasswd location | `/etc/nginx/hostrix-auth` | nginx workers read it per request and cannot enter `/etc/hostrix`. |
| Agent unit | no `User=root`; `AF_INET/6` allowed | systemd 255 drops CAP_SETUID when `User=` is set with NoNewPrivileges; `nginx -t` opens sockets. Both found by the real-system tests. |

## 11d. Phase 4 design (databases, DNS, FTP/SFTP/SSH)

```
 browser --HTTPS--> hostrix-api --RPC--> hostrix-agent (root) --> MariaDB (unix socket, Go driver)
     |                                          |--> PowerDNS (HTTP API on 127.0.0.1, pdnsutil for DNSSEC)
     +-POST token-> nginx :2096 -> phpMyAdmin   |--> Pure-FTPd (virtual users, PureDB)
          (own FPM pool, user hostrix-pma)      +--> sshd (drop-in + hostrix-keys/ + systemd bind mounts)
```

- **MariaDB.** The agent talks to the server through the Go driver on the unix socket (root, `unix_socket` auth); **user SQL never goes through the `mariadb` CLI**, because `\!`/`system`/`pager` there would be code execution. Names must be `<account>_<suffix>`; passwords arrive only as `mysql_native_password` hashes; the privilege allowlist excludes FILE/SUPER/GRANT OPTION; `GRANT` schema names are escaped (`_` becomes `\_`). Imports are split by our own splitter (quotes, comments, executable comments, `DELIMITER`) and run as a throw-away `hxtmp_*` user that only has the target schema. Dumps and imports open files with `openat2(RESOLVE_BENEATH|NO_SYMLINKS)` inside the tenant's home.
- **phpMyAdmin SSO.** `POST /databases/sso` makes the agent create a short-lived `hxsso_*` MariaDB user and a single-use token file readable only by `hostrix-pma`. The browser POSTs the token to `/hostrix-signon.php` (never a URL), which `rename()`s the file (atomic, single use), stores the credentials in a `Secure; HttpOnly; SameSite=Strict` session and redirects. A reaper drops expired users/tokens. phpMyAdmin has its own port (2096), its own FPM pool and no login form.
- **DNS.** PowerDNS (gsqlite3) with its HTTP API bound to loopback and keyed from `/etc/hostrix/pdns-api.key`. `dns.zone.apply` is an idempotent whole-zone sync (no write when nothing changed; SOA serial left to PowerDNS; `_acme-challenge` TXT rrsets preserved; zone ownership recorded in the zone `account` field). Zones come from an editable default template (`{domain}`, `{ip}`, `{ip6}`); subdomains add system-managed A records to the parent zone. DNSSEC (ECDSA P-256) via `pdnsutil`, DS shown in the UI. Wildcard certificates use DNS-01 through the same agent (`dns.acme`). Secondary servers: `dns.cluster` writes `hostrix-cluster.conf` (`primary=yes`, `allow-axfr-ips`, `also-notify`).
- **FTP.** Pure-FTPd virtual users (bcrypt in `pureftpd.passwd`, `pure-pw mkdb`), chrooted to a directory of the tenant's home, **TLS required**, passive ports 30000-30100, unix/PAM auth disabled.
- **SSH/SFTP.** Key-only. Public keys live in root-owned `/etc/ssh/hostrix-keys/<user>`. Group `hostrix-sftp`: `internal-sftp` chrooted to `/srv/hostrix-sftp/%u` (the home is bind-mounted into it by a systemd mount unit; no forwarding). Group `hostrix-shell` (admin/package opt-in): `ForceCommand hostrix-agent shell`, a bubblewrap jail (own mount namespace, only the tenant's home, no other homes, no `/etc/hostrix`). The shell `Match` block is first because the first match wins.
- **Account lifecycle.** Suspending revokes FTP and SSH; deleting an account drops its databases/users, zones, FTP logins, keys and SFTP jail *before* the Linux user, and aborts (keeping the row `pending_delete`) if a cleanup step fails.

### Phase 4 deviations / decisions
| Item | Decision | Why |
|---|---|---|
| Database CLI | Go driver, not `mariadb` | client-side commands in a dump are command execution |
| SFTP auth | keys only | no password hashes in sshd's reach, no brute-force surface |
| Jailed shell network | shares the host network | a netns jail needs a per-tenant bridge/firewall design (Phase 7) |
| Addon-domain ownership | still **not verified** | needs a delegation check through the public resolver path (Phase 7) |
| Suspension of DB logins | not done | FTP/SSH/web are revoked; locking MariaDB accounts is planned with the Phase 6 job runner |

## 11e. Phase 5, step 1 (mailboxes)

`mail.sync` replaces an account's mail domains and mailboxes in `/var/lib/hostrix-mail/mail.db` (rollback journal, group `postfix`), which Postfix and Dovecot read, and writes the DKIM keys Rspamd signs with. Dovecot delivers over LMTP as the owning account into `/home/<acct>/mail/<domain>/<box>/Maildir`.

| Decision | Why |
|---|---|
| Opt-in (`install --mail`), Ubuntu 24.04 only | memory use; Dovecot 2.4 on Debian 13 needs a different configuration |
| Rspamd and Redis listen on Unix sockets; the Rspamd HTTP workers are off | tenants share the machine and must not be able to ask for a DKIM signature |
| No `permit_mynetworks`; `authorized_submit_users = root` | a tenant could otherwise send as another tenant |
| Bcrypt (`BLF-CRYPT`) mailbox passwords | same format as FTP, built into Dovecot |
| E-mail only on primary and addon domains | they own a DNS zone |

## 11f. Webmail (Roundcube)

Ubuntu's Roundcube runs on nginx port 2095 with its own system user and PHP 8.3 pool; its settings, key, SQLite database and token folder are described in `internal/agent/install/webmail.go`.

One click: `POST /mail/mailboxes/{id}/webmail` makes the agent (`webmail.login`) store the hash of a random password in the table `webmail_logins` of the mail database and write a single-use token file readable only by `hostrix-webmail`. The browser POSTs the token to Roundcube, where the plugin `hostrix_sso` consumes it and signs in. Dovecot reads the table as a second password source and accepts that password from 127.0.0.1/::1 only.

| Decision | Why |
|---|---|
| A temporary password per mailbox, no Dovecot master user | one master secret would open every mailbox |
| Only the owning account, never an administrator or an impersonated session | reading a customer's mail is not a panel task |
| nginx hands PHP only Roundcube's two cookies | browsers send the panel's session cookies to every port of the host |
| The database is created and upgraded by `updatedb.sh` as `hostrix-webmail` | root never opens a file in a folder webmail can write to |
| apt is pinned to Ubuntu for `php*` while installing | with another PHP repository the `php` package would pull in Apache |

## 12. Phase map

| Phase | Scope |
|---|---|
| 1 | These documents |
| 2 | Installer, auth (Argon2id/TOTP/tokens), agent skeleton + protocol, users/packages/resellers, dashboard, `hostrixctl` basics, CI + Docker rig |
| 3 | Domains, Nginx, PHP-FPM, SSL, File manager |
| 4 | MariaDB + SSO, PowerDNS, FTP/SFTP/SSH keys |
| 5 | Mail stack + webmail |
| 6 | Node/Python manager, Git deploy, cron, backups |
| 7 | Hardening, WAF/ClamAV/firewall, reseller polish, OpenAPI/CLI/webhooks, one-click apps, i18n, docs, load tests |
