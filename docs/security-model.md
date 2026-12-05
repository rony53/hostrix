# Hostrix — Security model

## 1. Trust boundaries

```
 Internet ──► [Nginx tenant sites]            tenant code (untrusted)  ── runs as tenant uid
 Internet ──► [hostrix-api :2087/:2083]       semi-trusted (parses hostile input; non-root)
                    │ Unix socket
              [hostrix-agent]                  TRUSTED (root, tiny, whitelist)
                    │
              OS services / tenant homes
```
- **Tenants are hostile to each other and to the server.** Admin and resellers are trusted but audited.
- **The API process is assumed compromisable** (it parses the most attacker-controlled data). The design goal is that this yields only whitelisted actions, not a root shell.

## 2. Flagged risks and mitigations

| ID | Risk | Mitigation | Residual |
|---|---|---|---|
| R1 | **Compromised API calls agent as any actor.** `actor` in the envelope is asserted by the API; the HMAC key is readable by the API user. | Agent has a closed action set; typed args with strict validators; no exec/path/flag passthrough; per-action ownership re-check; rate limits and anomaly detection in agent journal (e.g. mass delete); agent journal is root-owned, append-only (`chattr +a`) and shipped off-box. | A compromised API can still abuse legitimate actions (create/delete tenants, read tenant data via helper actions). Limited blast radius, not zero. |
| R2 | **Command/argument injection in the agent.** | Single `execx` package; absolute binaries from a compiled-in table; argv arrays only; `--` separators; no `sh -c`; linter forbids `os/exec` elsewhere; fuzzing in CI. | Bugs in third-party tools' parsing of validated args. |
| R3 | **Path traversal / symlink and TOCTOU escape in file manager.** | File ops run in a **helper re-exec'd as the tenant uid with no capabilities**, using `openat2(RESOLVE_BENEATH\|RESOLVE_NO_MAGICLINKS)` / Go `os.Root`; absolute paths rejected; archive extraction rejects `..`, absolute, device nodes, and symlinks pointing outside; setuid/setgid bits stripped. Root never operates on tenant paths directly. | Kernel/FS bugs; hardlink tricks limited by `fs.protected_hardlinks=1`. |
| R4 | **Tenant escapes isolation** (reads other homes, ptrace, signals). | Home `0700`; per-tenant uid; `open_basedir`; `hidepid=2` on `/proc`; `fs.protected_*`; `kernel.yama.ptrace_scope=1`; systemd sandboxing on tenant services (`ProtectSystem`, `PrivateTmp`, `NoNewPrivileges`); PHP `disable_functions`. | Shared-kernel model: kernel LPE = full compromise. `dedicated` isolation and keeping the kernel patched reduce, not remove, this. |
| R5 | **Config injection** via domain names, ini values, redirects, docroots, error pages into Nginx/Postfix/pdns config. | All generated configs from `text/template` with values pre-validated by narrow grammars (domain = RFC1035 labels, ini keys allowlisted, values charset-limited, URLs parsed and re-serialized). Never user-provided config text. Every apply passes `nginx -t`/equivalent or is rolled back. | Custom Nginx snippets are not offered in v1 for this reason. |
| R6 | **Secrets at rest**: DB leak or backup exposure of TOTP seeds, ACME/DKIM/TLS keys, env vars, backup credentials. | AES-256-GCM envelope encryption (`master.key`, 0400, separate from DB); Argon2id (m=64MiB,t=3,p=2 tunable) for passwords; high-entropy tokens stored as SHA-256; secrets redacted from logs/audit. | `master.key` must be readable by the API → protects against DB-file/backups leak, **not** API compromise. Optional later: master key in TPM/KMS. |
| R7 | **Jailed shell escape** (SSH shell access). | Off by default, admin/package opt-in; `bubblewrap` namespaces + seccomp profile, no setuid binaries, read-only system mounts. | Namespace-escape CVEs; treat shell access as higher risk. |
| R8 | **Brute force / credential stuffing** on panel, SSH, FTP, mail. | Per-IP + per-account rate limits, lockout with exponential backoff, TOTP, Fail2ban jails for SSH, FTP, mail and the panel once an administrator installs it (R42), constant-time comparisons, generic error messages. | Distributed low-rate attacks; mitigated by 2FA enforcement for admins. |
| R9 | **`curl \| bash` installer trust.** | Bootstrap script is tiny and auditable; downloads release + `SHA256SUMS` + minisign signature, verifies against a public key pinned in the script and the repository; `--dry-run` and documented manual install. | Initial pinned key distribution relies on the project site/repo integrity. |
| R10 | **Panel update supply chain.** | Signed releases (minisign), version pinning, atomic swap with automatic rollback if the new binary fails its self-test; update only from configured channel. | Compromise of signing key. |
| R11 | **XSS/CSRF/SQLi/SSRF in panel.** | React escaping + strict CSP (no inline scripts, nonce'd), `Strict-Transport-Security`, `X-Content-Type-Options`, `Referrer-Policy`, frame-ancestors none (except where SSO needs); CSRF tokens + SameSite=Strict; sqlc parameterized queries only (lint-enforced); webhook/ACME/git fetchers resolve-then-check against private ranges; user content (logs, file names) always rendered as text. | Third-party UI deps; `npm audit`/Dependabot in CI. |
| R12 | **Impersonation abuse.** | Role-gated, always audited with both identities, banner, short TTL, blocked on credential/2FA/token/delete actions, notification to the user optional per policy. | Malicious admin remains trusted by design. |
| R13 | **Mail**: open relay, spoofing, outbound spam from compromised tenant. | Authenticated submission only (587/465, TLS required), per-mailbox/per-account hourly limits, Rspamd outbound scoring, DKIM/SPF/DMARC auto-published, queue viewer + per-account hold. | Reputation damage can lag detection. |
| R14 | **DNS**: tenant adds records for zones they don't own; dangling-CNAME takeover; DNS-01 credential exposure. | Zone ownership tied to `domains.user_id`; global uniqueness of domain names; ownership verification for addon/alias domains; DNS-01 uses a scoped PowerDNS API key held by the agent, not tenants. | Registrar-side issues out of scope. |
| R15 | **DB SSO / webmail SSO token theft.** | Single-use, ≤60 s, bound to session + IP-agnostic nonce, delivered by POST, consumed server-side; phpMyAdmin/Roundcube run on a separate origin with their own hardening. | Third-party app vulns; keep updated. |
| R16 | **Disk/inode/CPU exhaustion by one tenant.** | Quotas, cgroup slices, php pool limits, `request_terminate_timeout`, upload size limits, Nginx `limit_req/conn` defaults. | Shared FPM master cannot be cgroup-bound per tenant (see architecture §5). |
| R17 | **Half-applied change breaks other tenants.** | Transaction engine: validate → atomic write → verify → reload → rollback on failure; per-resource locks; debounced reload; `reconcile` repairs drift. | Failures in the rollback itself are surfaced loudly and logged. |
| R18 | **Audit tampering.** | Separate `audit.db`; append-only triggers; hash chain; head hash shipped to remote; agent journal `chattr +a`. | Root on the box can still alter local evidence; off-box shipping covers detection. |

### Phase 3 additions

| ID | Risk | Mitigation | Residual |
|---|---|---|---|
| R19 | **Config injection into nginx/PHP-FPM** through domain names, redirects, docroots, error-page paths, realms, PHP values. | Shared grammars in `internal/webspec`, applied in the API (before persisting) *and* in the agent (before rendering); templates only receive validated values; 38 injection cases are unit-tested; `nginx -t`/`php-fpm -t` gate every reload. | A grammar bug. Fuzzing is planned for Phase 7. |
| R20 | **A tenant publishes another file through the web server** (symlink to `/etc/passwd`, docroot pointing out of the home). | Docroot resolved with `EvalSymlinks` must stay in the (resolved) home; nginx `disable_symlinks if_not_owner`; PHP `open_basedir`; dotfiles denied. Verified for real (404 on a root-owned symlink target). | TOCTOU between check and use is bounded by `if_not_owner` and by what the web user can read through ACLs. |
| R21 | **File-manager path escape / symlink / hardlink / FIFO / archive attacks.** | Helper runs as the tenant uid with no capabilities; `os.Root` containment; `..` rejected, not clamped; archive extraction rejects traversal, skips symlinks/hardlinks/devices, strips setuid, enforces size/entry/ratio caps; FIFOs opened non-blocking; mutations refuse the trash area; downloads are `attachment` + `CSP: sandbox`. Tests include zip-slip, symlink-out, cross-tenant links. | Kernel bugs; agent-side `actor` is asserted by the API (R1). |
| R22 | **Cross-tenant PHP access.** | Per-account pool and uid, `open_basedir`, private tmp/session dirs, homes `0700` + ACL for the web user only. Verified for real: a script in one tenant cannot read another's file or `/etc/passwd`. | Shared FPM master/kernel (see architecture §5). |
| R23 | **Private-key exposure** (TLS/ACME). | Encrypted in the DB with a row-bound AAD; installed 0600 root-only; never returned by the API; excluded from the agent journal (arg hash only) and from logs (checked in the integration test). | `master.key` is readable by the API (R6). |
| R24 | **Permissions silently weakened by umask.** | Both services run with `UMask=0077`; directories/files that other users must read are chmod'ed explicitly. Two real bugs of this class were found by the integration tests and fixed (htpasswd dir, ACME challenge files). | New code paths must keep doing this; covered by the real-system flow. |
| R25 | **Hardening that breaks functionality.** | The real-system flow asserts the agent still has CAP_SETUID and can run `nginx -t` inside its sandbox, with privileged ports restricted as on a real server (Docker's default hid a missing CAP_NET_BIND_SERVICE until a real install). | Capability set re-reviewed per release. |

### Phase 4 additions

| ID | Risk | Mitigation | Residual |
|---|---|---|---|
| R26 | **SQL to code execution** via client commands in a dump or console (`\!`, `system`, `pager`, `source`). | The agent uses the Go driver only; the `mariadb` binary is not in the exec allowlist. Imports run as a throw-away one-schema user, so `GRANT`/`CREATE USER` inside a dump fails. Verified for real. | `mariadb-dump`/`mariadb-check` still run as root with a fixed argv. |
| R27 | **Privilege escalation through grants** (`GRANT OPTION`, `FILE`, `SUPER`, wildcard schema). | Closed privilege allowlist; identifiers must carry the account prefix; schema names are escaped for `GRANT`; `LOAD_FILE`, `CREATE DATABASE`, reading `mysql.*` verified to fail. | A MariaDB privilege bug. |
| R28 | **Password exposure** (DB/FTP). | DB passwords reach the agent only as native hashes; FTP as bcrypt; neither is logged or journaled (asserted); API responses never contain them. | The API process briefly holds the cleartext it just received. |
| R29 | **SSO token theft/replay.** | 60 s TTL, single use (atomic `rename`), POST only (never in a URL, history or logs), `Secure; HttpOnly; SameSite=Strict` cookie, token files readable by `hostrix-pma` only, expired users reaped, route refuses API-token callers. | An attacker who can already read the user's browser memory. |
| R30 | **Cross-tenant DNS** (editing another zone, hijacking `_acme-challenge`). | Zone ownership recorded per account and checked on every call; user-role actors may act only on their own account (agent-side check); system-managed records are read-only; ACME TXT is preserved by sync. | Addon-domain ownership is not verified (R14). |
| R31 | **DNS amplification / open services.** | PowerDNS API on loopback with a key; zone transfers refused unless the admin adds a secondary; MariaDB not publicly reachable unless an admin enables it and the customer whitelists IPv4s. | Authoritative DNS is a public service by nature; rate limiting is a Phase 7 firewall task. |
| R32 | **SSH escape / lateral movement.** | Key-only auth; keys in root-owned files with no options accepted from users; SFTP chroot + `internal-sftp` + no forwarding; shell opt-in and bubblewrap-jailed (other homes and `/etc/hostrix` invisible); suspension revokes access. | Jailed shell shares the host network and kernel (see architecture 11d). |
| R33 | **FTP downgrade / cleartext logins.** | `TLS 2` (refuse plain connections), unix/PAM auth removed, chroot per account. Real-system verification pending. | `home_subdir` symlink swap (TOCTOU) by the tenant stays inside the tenant's own tree. |

### Scheduled jobs

| ID | Risk | Mitigation | Residual |
|---|---|---|---|
| R34 | **Scheduled jobs give a customer command execution**, even without shell access. | Each job runs as the account's user with `NoNewPrivileges`, `ProtectSystem=strict`, an empty `/home` apart from its own, no `/etc/hostrix`, inside the account's cgroup slice, for at most one hour; the command is written only to a root-owned script, never into a unit file; logs are opened by the user, not root; suspension and deletion remove the jobs. | The job has network access and shares the kernel, like PHP sites. |

| ID | Risk | Mitigation | Residual |
|---|---|---|---|
| R35 | **Long-running customer applications** (Node.js) and `npm install` execute customer and third-party code. | Same sandbox as scheduled jobs; the service may only listen on its assigned port; environment values are encrypted at rest and kept in root-only files; `npm install` runs as the customer with a time limit. | Other local processes can connect to the port on 127.0.0.1; an application may bind all interfaces on its port, so keep 20000-29999 closed in the firewall (the Hostrix firewall closes them when on). |
| R36 | **Git deploy and its webhook**: an unauthenticated endpoint can start a deployment, and repository content ends up on a website. | The delivery must carry a valid HMAC or token for that deployment's random secret; only the branch name is read from it; git runs as the customer in the sandbox with HTTPS/SSH only; repository metadata is kept outside the web root; deploy keys and secrets are encrypted at rest; requests are rate limited and pushes are coalesced. | The first SSH connection trusts the server's host key; a GitLab token is replayable if the delivery is sent without TLS verification and intercepted. |

### API, login links and MCP

| ID | Risk | Mitigation | Residual |
|---|---|---|---|
| R37 | **Login link theft or misuse** (a URL that signs in without password or 2FA). | Needs a token with the separate `login` scope, a provider's session, or the customer's own session for their own account; customer accounts only; resellers need the right to sign in as customers; single use, 2 minutes by default (longer or without expiry only from a signed-in session), listed and deletable by whoever made it, removed on password change or reset, two-factor activation and suspension, the maker's right checked again when used, hashed at rest, secret in the fragment (never in server logs); exchange refuses cross-origin requests; the session is impersonated, 30 minutes, audited with both names, and cannot touch password, 2FA or tokens. | Whoever sees the link first can use it, for a link without expiry at any later time. A stolen `login` token reaches every customer of its owner. |
| R38 | **Prompt injection through MCP**: text in a customer's files or records instructs the connected assistant. | MCP adds no rights: each tool call is an API request with the user's token, so ownership, scopes, validation and audit apply; sign-in and token endpoints are not reachable; browser cookies are not accepted; destructive tools are marked. | Within the token's rights the assistant can do harm; use read-only tokens and client-side confirmation. |
| R39 | **Usage collection reads tenant-controlled trees and logs as root.** | The walk is confined with `os.Root` and follows no symlinks; log names come from validated domains in a root-owned folder; only sizes are returned; one run per account at a time. | A very large home takes long to measure. Web logs are not rotated by Hostrix. |
| R40 | **API tokens can be copied again**, so a usable form of each is stored. | Encrypted (AES-GCM) with the panel key and bound to its row; requests are still checked against the hash; only the owner's signed-in session may read it, never an API token or an impersonated session; each reading is audited. | Whoever holds the owner's session, or both the database and the panel key, can read the tokens. |

### Server protection

All of it is for administrators in a browser session (API tokens are refused), changes are audited, and the agent validates every value again.

| ID | Risk | Mitigation | Residual |
|---|---|---|---|
| R41 | **A firewall change locks everyone out**, or the rules are abused to cut off the server. | New rules are undone after 90 s unless confirmed (the undo timer is created before they load); only confirmed rules load at boot; SSH ports reported by `sshd -T` and the administrator panel port are always opened; loopback, the requester's own address and very large networks cannot be blocked; if restoring fails the Hostrix table is removed. Hostrix owns only `table inet hostrix`; it refuses to run beside an active ufw. | The confirmation can travel over an already open connection, so it does not prove that new connections work. Failing open leaves the server unfiltered. |
| R42 | **Fail2ban bans the wrong address**, or a visitor forges log lines to get others banned. | The panel writes one fixed log line holding only the peer address; the filter reads only the panel service's journal; trusted addresses can be listed; bans are visible and can be lifted. | People behind one shared address share a ban. |
| R43 | **CrowdSec sends data to a third party** and acts on its list. | Not installed by default; installing needs the password and an explicit consent; the page can unblock and switch it off. | crowdsec.net learns which addresses attacked the server. A wrong list entry blocks a real visitor. Ubuntu's 1.4 packages are old (`universe`). |
| R44 | **The web firewall breaks websites or records secrets.** | Starts in detection only; every change must pass `nginx -t` or is rolled back; per-rule exceptions; each website can be switched off in its own nginx server blocks, never by a rule that trusts the Host header (R46); an update rewrites an older configuration; the audit log keeps no request headers or bodies and is rotated. | The logged request address can hold tokens from query strings. Requests nginx answers itself (unknown host names, redirects) are not inspected. Packages are from `universe`. |
| R45 | **Rights outside the agent sandbox**: nft and the installers need more than the agent has. | Fixed argv through `systemd-run` transient units; rule files are rendered only from validated typed values into a root-only folder; the install unit accepts only the three known tool names; apt may not remove packages. | A compromised API (R1) can change or switch off the protections. |
| R46 | **A website's protection is switched off** by its owner or someone holding the owner's session, or an exception for one website is abused to skip the check on another. | Websites are checked by default; only whoever manages the domain may switch it, from a signed-in browser (no API tokens); each change is audited; the switch is `modsecurity off` in that website's server blocks, so it follows nginx's own choice of website. | A customer can leave their own website unprotected; the administrator cannot force it on. |

### E-mail forwarding, replies, filters and lists

| ID | Risk | Mitigation | Residual |
|---|---|---|---|
| R47 | **Automatic replies need to send mail without a mailbox sign-in**, which hosting accounts must not be able to do. | Dovecot's own vacation action would send as the customer's user and is not used. A separate program run by Postfix as the user `hostrix-reply` composes the reply from root-written text; only `root` and that user may submit locally; its internal address cannot be written to from outside or by signed-in senders; replies have an empty envelope sender and are marked automatic; bounces, lists, automatic and spam mail are not answered; one reply per sender and interval. | A forged sender address receives the reply (backscatter), at most once per interval. |
| R48 | **A forwarder, list or reply is used to reach other people's addresses** or to loop mail. | Addresses follow a closed grammar (no pipes, files or includes) and counts are limited; a members-only list is checked at SMTP time, another account's aliases are not expanded into it, and no automatic reply is sent to it; Postfix detects forwarding loops. | "Signed in" means any mailbox of this server, not only members. Anyone may write to an open list. Forwarding to outside addresses passes incoming spam on and can harm the server's reputation. |
| R49 | **A spam filter script is injected** or reads another account's rules. | Customers choose only an action, a level and addresses; the script is built from validated values, compiled by root, and readable by the owning account's group only; a score header written by the sender is removed. | Sender lists match the From header, which can be forged. |
| R50 | **Updating an installed mail server** runs packages and rewrites settings as root. | Administrators only, with the password, from a signed-in browser; only a Hostrix-managed server; apt may not remove packages; changed files are put back if a check or restart fails. | The added package stays installed after a failed update. |

## 3. Input validation policy
- Validate at the edge (JSON schema from OpenAPI) **and** again in the agent action's `Validate` (never trust the caller).
- Allowlists over denylists. Shared grammars in `internal/validate`: usernames, domain labels (IDNA→punycode), emails, relative paths (no `..`, no NUL, max depth/length), ini keys/values, cron expressions, CIDR.
- No shell string concatenation anywhere. SQL parameterized only.

## 4. Agent hardening (systemd)
```
User=root
NoNewPrivileges=no   # needs setuid() to drop to tenant uids; compensated below
CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_KILL CAP_NET_BIND_SERVICE   # CAP_SYS_ADMIN only if quota/bwrap prove to need it; decided in Phase 2
ProtectSystem=strict   ReadWritePaths=/etc /var/lib/hostrix /home /var/spool /run …
ProtectHome=no   PrivateTmp=yes   ProtectKernelModules=yes   RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
SystemCallFilter=@system-service   MemoryDenyWriteExecute=yes   LockPersonality=yes
```
The exact capability set is finalised in Phase 2 against real actions; any capability added requires a security-doc note.

## 5. Hardening defaults installed on the server
Installed: the `nftables` package, panel port TLS ≥1.2, HSTS. Available to an administrator, off until switched on: the default-drop firewall, Fail2ban, CrowdSec and ModSecurity (R41-R46).

Design targets, **not** applied by the installer yet: disabling SSH root password login, unattended security updates, `hidepid`, sysctl hardening.

## 6. Logging and audit
Every authenticated mutating request writes an audit row (actor, impersonator, IP, action, target, outcome). Failed authz is logged as `denied`. Agent journals every action with args hash (not secrets). Logs are rotated; tenants can read only their own access/error logs.

## 7. Vulnerability handling
`SECURITY.md` with private disclosure address, 90-day coordinated policy, signed advisories, `govulncheck`/Dependabot/CodeQL in CI.
