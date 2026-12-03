# Roundcube Webmail Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans or superpowers:subagent-driven-development to implement this plan task-by-task.

**Goal:** Webmail on port 2095, with mailbox-password sign-in and one-click sign-in from the panel.

**Architecture:** Ubuntu's Roundcube behind its own nginx server and PHP-FPM pool. One-click uses a temporary per-mailbox password that Dovecot accepts from this machine only; a single-use token file hands it to a small Roundcube plugin.

**Tech Stack:** Go 1.26, Dovecot 2.3, Postfix, Roundcube 1.6 (Ubuntu 24.04), PHP 8.3, nginx, React/TS.

**Spec:** docs/superpowers/specs/2026-12-03-roundcube-webmail-design.md

## Global Constraints

- Ubuntu 24.04 only. Packages without recommends; apt runs with `--no-remove`.
- Port 2095. Token valid 60 seconds. Temporary password valid at most 8 hours.
- User `hostrix-webmail`. Root-written state lives in `/var/lib/hostrix-webmail` (root owned), never below `/var/lib/hostrix`.
- No master password. Mailbox passwords are neither read nor changed.
- One-click: only the owning hosting account; cookie sessions only; never while impersonating.
- `--force` keeps the Roundcube database and its encryption key.
- Tests run in Docker `golang:1.26`; `go test ./...` passes as root and unprivileged.

## Review Focus

- Panel cookies (`__Host-hx_session`, `__Host-hx_user`) reach port 2095 because cookies ignore ports: nginx must not pass them to Roundcube's PHP (Task 4, checked in Task 8).
- A temporary password used from another address must be refused, for IMAP and for sending (Tasks 1, 8).
- A mailbox suspended, deleted or given a new password while a webmail session is open loses access (Task 2).
- The `hostrix-webmail` user plants a link in the token folder: root must not write or chown through it (Task 3).
- Webmail setup fails on a server with working mail: mail keeps working and the button allows a retry (Tasks 4, 5).

---

### Task 1: Prove the assumptions on Ubuntu 24.04

**Files:** Create `test/webmail/prove.sh`.

- [ ] In a throwaway `hostrix-it-ubuntu24` container install the mail packages and `roundcube-core roundcube-sqlite3` without recommends, with a hand-written SQLite mail database, the second `passdb` below and the Hostrix Dovecot settings.

```
# /etc/dovecot/hostrix-webmail.conf, included after the main passdb
passdb {
  driver = sql
  args = /etc/dovecot/hostrix-webmail-sql.conf.ext
}
# password_query
SELECT m.address AS user, w.password, '127.0.0.1,::1' AS allow_nets
FROM webmail_logins w JOIN mailboxes m ON m.address = w.address
WHERE m.address = '%u' AND m.login = 1 AND w.expires > CAST(strftime('%%s','now') AS INTEGER)
```

- [ ] Check: both passwords sign in over IMAP on 127.0.0.1; the temporary one is refused on the container's network address (IMAP 993, submission 587) and after expiry; sending with it from 127.0.0.1 works only as that address.
- [ ] Record in the script's header: installed Roundcube version, document root, SQLite schema file, plugin folder, PHP packages pulled in, and that no Apache or second PHP version arrived.
- [ ] Expected: script ends `ALL WEBMAIL CHECKS PASSED`. **If `allow_nets` or the second passdb fails, stop and ask the user.** Commit.

### Task 2: Temporary logins in the mail database

**Files:** Modify `internal/agent/actions/mail.go`; test `internal/agent/actions/webmail_test.go`.

**Interfaces:** Produces table `webmail_logins(address TEXT PRIMARY KEY, password TEXT NOT NULL, expires INTEGER NOT NULL)` in `mailSchema` (one temporary login per mailbox; a new click replaces it).

- [ ] Failing tests: `TestMailSyncKeepsWebmailLoginOfUnchangedMailbox`; `TestMailSyncDropsWebmailLoginOnPasswordChangeSuspensionAndRemoval` (three cases, each leaves no row); `TestRemoveAccountMailDropsWebmailLogins`; another account's row survives all of them.
- [ ] Run: `go test ./internal/agent/actions/ -run Webmail` → FAIL (no such table).
- [ ] Implement in `mailSync` (compare old and new hash and login flag inside the same transaction) and `removeAccountMail`. Run → PASS. Commit.

### Task 3: `webmail.login` action

**Files:** Create `internal/proto/webmail.go`, `internal/agent/actions/webmail.go`; modify `actions.go` (paths, registry).

**Interfaces:**
- `proto.ActWebmailLogin = "webmail.login"` (role "user"), `WebmailLoginArgs{Owner Owner; Address string}`, `WebmailLoginResult{Token string; ExpiresIn int}`
- `Paths.WebmailDir = "/var/lib/hostrix-webmail"`, `Paths.WebmailUser = "hostrix-webmail"`
- Token file `WebmailDir/sso/<43-char token>`, mode 0600, owner webmail user: `{"user","pass","exp"}`

- [ ] Failing tests: `TestWebmailLoginIssuesTokenForOwnMailbox` (row holds a hash that matches the token file's password, expiry within 8 h, token expiry within 60 s, password absent from the result); `TestWebmailLoginRefusesForeignSuspendedAndUnknownMailbox` (nothing written); `TestWebmailLoginDoesNotFollowPlantedLinks`; `TestWebmailLoginRemovesStaleTokensAndExpiredRows`; `TestWebmailLoginWithoutWebmail` (`CodeNotFound`).
- [ ] Implement: `O_CREATE|O_EXCL|O_NOFOLLOW`, chown through the open file; bcrypt with the `{BLF-CRYPT}` prefix; lock "mail". Run → PASS. Commit.

### Task 4: Installer

**Files:** Create `internal/agent/install/webmail.go`, `webmail/hostrix_sso.php`, `webmail_test.go`; modify `mail.go` (`dovecotConf` adds `!include_try /etc/dovecot/hostrix-webmail.conf`).

**Interfaces:**
- `install.InstallWebmail(ctx context.Context, o MailOptions) error` (`Host` unused); requires a Hostrix mail server.
- `(in *installer) webmailConfigure(ctx) error`

Contents: packages (names from Task 1, preseed `roundcube/dbconfig-install false`); user; PHP 8.3 pool with its own socket, `open_basedir`, session and upload folders; SQLite created once, `updatedb.sh` on later runs; `des_key` generated once into `WebmailDir/des.key`; `config.inc.php` (IMAP `localhost:143`, SMTP `tls://localhost:587` with the user's own credentials, no certificate check on loopback, `login_rate_limit`, plugin `hostrix_sso`, installer off); existing `dovecot.conf` gets the include once; nginx `00-webmail.conf`.

- nginx: `limit_req` only for `POST` login requests; `fastcgi_param HTTP_COOKIE` set from a `map` that removes every `__Host-hx_` cookie; deny `config`, `temp`, `logs`, `SQL`, `bin`, `installer`, dot files.
- Plugin: on `POST` with `_hostrix_token`, reject `Sec-Fetch-Site: cross-site`, consume the file by atomic `rename`, check `exp`, set credentials in the `authenticate` hook.

- [ ] Failing tests (`Root` mode, fake runner): `TestWebmailConfigKeepsKeyAndDatabaseOnRerun`; `TestWebmailVhostStripsPanelCookiesAndDeniesInternals`; `TestDovecotIncludeAddedOnce`; `TestWebmailNeedsHostrixMail` (error, nothing written); `TestWebmailFailureRestoresDovecot` (a failing `doveconf -n` leaves the previous files and the fake runner sees no mail service stopped).
- [ ] Implement; run → PASS. Commit.

### Task 5: Install from the panel and from the command line

**Files:** Modify `actions/webmail.go`, `actions.go`, `cmd/hostrix-agent/main_linux.go`, `install/install.go`, `install/mail.go`.

**Interfaces:**
- `ActWebmailStatus = "webmail.status"` → `WebmailStatusResult{Supported bool; State, Message string}`; `ActWebmailInstall = "webmail.install"` (admin)
- Unit `hostrix-webmail-install`, subcommand `webmail-install`, record `actions.WebmailRecord = "webmail"` in `MailStateDir`, same `lockInstalls()`

- [ ] Failing tests: `TestWebmailInstallStartRunsItsOwnUnit`; refused when mail is absent, unsupported system, already running or done; `TestWebmailStatusReportsDeadInstallAsFailed`.
- [ ] `mail-install` and `install --mail` run the webmail step after mail succeeds; its failure is recorded as webmail "failed" and leaves mail done. `install --force` on a server with webmail configures it again. `install --mail` sets `webmail.enabled` on success. Run → PASS. Commit.

### Task 6: API

**Files:** Create `internal/api/webmail.go`, `webmail_test.go`; modify `router.go`, `http.go`, `csp_test.go`, `mail.go` (overview).

**Interfaces:**
- `GET /api/v1/server/webmail`, `POST /api/v1/server/webmail/install` `{password}` (same rules as the mail install); status "done" sets `webmail.enabled=1`
- `POST /api/v1/mail/mailboxes/{id}/webmail` (cookieOnly) → `{url, token, expires_in}`, url `https://<host>:2095/?_task=login`
- `GET /api/v1/mail` gains `webmail: {available: bool, url: string, one_click: bool}`
- `formAction(requestHost string, ports ...string) string`

- [ ] Failing tests: owner gets a token; admin, reseller, other customer, API token, impersonated session, suspended account or mailbox are refused and the agent is not called; every use audited without the token; CSP lists ports 2096 and 2095; admin-only install with a wrong password refused.
- [ ] Implement; run → PASS. Commit.

### Task 7: Web interface

**Files:** Modify `web/src/pages/Mail.tsx`, `web/src/components/MailSetup.tsx`, `web/src/api.ts`, `web/src/api4.ts`.

- [ ] E-mail page: "Webmail: https://host:2095" line; **Open webmail** per active mailbox when `one_click`, posting `_hostrix_token` in a form to a new tab; administrators see **Install webmail** with password, progress and retry while it is missing.
- [ ] Run `npm run build` (no type errors) and check both states in the browser against a mock API. Commit.

### Task 8: End to end and documents

**Files:** Modify `test/webmail/prove.sh`, `README.md`, `docs/architecture.md`.

- [ ] Replace the hand-written setup in `prove.sh` with a real `hostrix-agent install --mail`; check: login page on 2095, password sign-in, token sign-in once and refused the second time, a message sent and received, panel cookies absent in PHP, temporary password refused from the network address, `install --force --mail` keeps `des.key` and the database.
- [ ] README: port 2095 in the firewall line and table, how to add webmail, remove "webmail" from "Not built yet". Run all tests (`-race` as root, unprivileged, `go vet`). Commit.
