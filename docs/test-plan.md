# Hostrix — Test plan (through Phase 4)

## Layers
| Layer | What | Where | Run |
|---|---|---|---|
| Unit | validators, crypto, protocol, Argon2id, TOTP (RFC 6238), RBAC matrix, rate limiter, store, audit chain, platform, txn/rollback, sysinfo | `internal/**/_test.go` | `make test` |
| Jail (real FS) | `os.Root` containment: symlink escapes (abs/rel/dir/nested), traversal, chunked upload/commit/mode preservation, FIFO no-hang, trash lifecycle, copy skipping links, zip/tar round trip, **zip-slip, absolute/backslash paths, symlink members, setuid stripping, entry/byte limits**, search/usage/paging | `internal/fsjail` | `make test` |
| Web rendering | nginx/PHP-FPM output for static/PHP/HTTPS/force-HTTPS/www modes/aliases/redirects/error pages/hotlink/protected dirs/suspended, and **38 injection attempts** rejected before rendering | `internal/agent/web` | `make test` |
| Agent actions (fake runner) | exact argv; idempotent re-apply; validate-before-act; **rollback when `nginx -t` fails or reload fails**; vhost takeover refused; unmanaged files never overwritten; docroot symlink escape; htpasswd modes; certificate validation (mismatched key, wrong host, expired, garbage); account delete removes only that tenant's vhosts/pools; `fs.exec` role/uid/op/chunk checks and concurrency limit | `internal/agent/actions` | `make test` |
| Agent socket | SO_PEERCRED allowlist, signature, replay, role downgrade, unknown action, journal | `internal/agent/server` | `make test` (Linux) |
| API (fake agent + fake ACME) | auth/lockout/CSRF/ports; 3-role authorization matrix on accounts, **domains, certificates, files** (cross-tenant = 404); quotas (domains/subdomains/aliases); validation never reaches the agent; DB revert on agent failure; redirects/PHP/error pages/protected dirs; cert issue/upload/delete ordering; **renewal**; suspend → 503; chunked upload, editor save/read, streamed download, error mapping, token scopes | `internal/api` | `make test` |
| Phase 4 units | SQL splitter (quotes, comments, executable comments, `DELIMITER`), identifier/privilege/native-hash rules, DNS record grammar + TXT chunking + SOA, SSH key parsing (options, DSA, weak RSA refused), DB/DNS/FTP/SSH agent actions against a fake SQL server and an httptest PowerDNS, jailed-shell argv | `internal/{dbspec,dnsspec,svcspec,agent/mdb,agent/jailshell,agent/actions}` | `make test` |
| Phase 4 API | quotas, tenant isolation (404), validation never reaching the agent, revert on agent failure, grants allowlist, remote hosts, SSO contract, DNS lifecycle with domains, template/cluster/DNSSEC, wildcard DNS-01, FTP/SSH, suspension revoking logins, delete cleanup order and abort | `internal/api/phase4_test.go` | `make test` |
| Web UI | typecheck + production build; manual browser check of login, Domains, Files, Monaco edit/save under the real CSP | `web/` | `npm --prefix web run build` |
| **Real system** | systemd Ubuntu 24.04 container: installer (dry-run, refusal on re-run, permissions, CAP_SETUID) then 90 assertions in the API/web flow (plus ~15 installer, permission and secrecy checks) against real nginx, PHP-FPM, TLS, Pebble and the file helper (see below) | `test/integration` | `make integration` (Docker) |

### What the real-system run proves (all executed, not simulated)
- Linux user/group, `0700` home with web-user ACL, cgroup drop-in applied by systemd, quota fallback warning.
- nginx serves HTTP and HTTPS (self-signed) immediately; unknown Host → 444; `nginx -t` always valid.
- PHP-FPM worker runs as the tenant uid; per-domain `memory_limit`/`upload_max_filesize` applied; **`open_basedir` blocks reading another tenant's file and `/etc/passwd`**; `shell_exec` disabled.
- A symlink to a root-owned file is not served; dotfiles are not served.
- Path/whole-domain redirects, force-HTTPS (ACME path exempt), add/strip-www, custom 404, hotlink protection (foreign/allowed/no referrer), HTTP basic auth with bcrypt (wrong password → 401).
- Subdomain with its own docroot; alias serving the parent's content; addon quota.
- **Let's Encrypt HTTP-01 against Pebble** (real ACME server + challenge DNS): certificate covers www and aliases, nginx serves it, key is `0600`.
- Custom certificate upload (mismatched key rejected).
- File manager as the tenant uid: 1.3 MB multi-chunk upload and streamed download byte-identical, editor save live, mode preserved, zip and tar.gz round trips, trash/restore, search, usage; **traversal, symlink-to-/etc, symlink-to-another-tenant, mkdir-through-symlink, FIFO, cross-account access all refused**; no root-owned files created in the home.
- Suspend → site answers 503 on HTTP and HTTPS, account expired at OS level; unsuspend restores. Delete removes vhosts, pool, certs, home; nginx stays valid; other tenant untouched.
- No passwords, protected-dir secrets or private keys in the agent journal, logs or system journal.

### What the Phase 4 real-system run is written to prove
> Status: not fully passed yet. MariaDB, phpMyAdmin SSO and DNS up to enabling DNSSEC have passed; DNSSEC disable, the later DNS checks, FTP, SSH, suspension and cleanup are still unverified.
- MariaDB: database/user/grant lifecycle with the account prefix; a granted user works, sees only its schema, cannot `LOAD_FILE`, create schemas or read `mysql.*`; only a native hash is stored; export, drop, import round trip as the tenant; `\!`/`system` in a dump is not executed; a dump cannot create users or widen grants; the remote whitelist edits the MariaDB host pattern; not listening publicly.
- phpMyAdmin SSO: GET refused, malformed token refused, valid token gives 303 with a `Secure; HttpOnly; SameSite=Strict` cookie, the tenant's schema is listed, second use of the token gives 403, no token files linger.
- PowerDNS: authoritative answers (A/CNAME/MX/TXT/NS) from the template, subdomain and alias zones, record add/delete visible immediately, long TXT chunking, CNAME conflicts refused, DNSSEC on/off with DS, API refuses anonymous callers, AXFR refused; **Pebble resolves through our PowerDNS**, so HTTP-01 and the **wildcard DNS-01** certificate are validated end to end.
- FTP over TLS: upload owned by the tenant uid, chroot, wrong password and plain-text login refused, disabled account refused, password stored as bcrypt only.
- SSH/SFTP: key login, chrooted SFTP (cannot reach `/etc`), password auth refused, forwarding refused, no shell by default, customers cannot grant themselves a shell, the jailed shell runs as the tenant uid and sees neither other tenants nor `/etc/hostrix`, a revoked key stops working, a generated private key is never stored.
- Suspension revokes FTP and SSH and unsuspension restores them; deleting the account removes databases, DB users, zones, FTP logins, keys and the SFTP jail.

## Bugs the real-system tests found (none were visible to unit tests)
`apt-get update` missing in the installer · PHP-FPM refuses to start with no pools · duplicate `ssl_protocols` vs distro nginx.conf · agent sandbox blocked `nginx -t` sockets ·
**systemd 255 drops CAP_SETUID when `User=root` + `NoNewPrivileges`** · `UMask=0077` locked nginx out of htpasswd/ACME directories (two places) · ACL mask changes `stat` modes.

## Planned
Fuzzing validators and the jail (Phase 7), authz matrix generated from OpenAPI (Phase 7), load test 1,000 accounts (Phase 7), Debian 13 / Alma 9 images (Phase 7), Playwright UI e2e (Phase 7).

## Known gaps
- Verified on Ubuntu 24.04 only. Debian 13 should work (same packages); RHEL-family PHP/nginx paths are implemented but **untested**.
- Quota enforcement needs a quota-enabled filesystem (warning path tested).
- Long operations are synchronous with a 2-minute cap until the job runner (Phase 6).
- Addon-domain ownership is still not verified (R14).
- phpMyAdmin is Debian-family only; MariaDB accounts are not locked on suspension; the jailed shell shares the host network.
- `go.mod` requires Go 1.26+ because dependency releases do; CI uses `go-version-file`.
