# Hostrix — REST API design

Base path `/api/v1`. How to use it, with examples and the MCP server: [api.md](api.md). An OpenAPI description is planned, not yet written.

## Conventions
- JSON only; `Content-Type: application/json`; request bodies are decoded with `DisallowUnknownFields` and size-limited (1 MB default; uploads use a dedicated chunked endpoint).
- Errors: RFC 9457 `application/problem+json` `{type,title,status,detail,code,errors[]}`; validator output is surfaced for `422`.
- Pagination: `?limit=50&cursor=…`; filtering `?q=`, sorting `?sort=-created_at`.
- Long operations: `202 Accepted` + `{job_id}`; `GET /jobs/{id}`; live stream `GET /events` (SSE, per-user filtered).
- Idempotency: mutating POSTs accept `Idempotency-Key`.
- Rate limits: per-IP and per-identity token bucket; stricter on `/auth/*`; `429` + `Retry-After`.
- Versioning: URL major; additive changes only within a version.

## Authentication
| Client | Mechanism |
|---|---|
| UI | `__Host-hx_session` cookie (HttpOnly, Secure, SameSite=Strict), server-side session, **CSRF** double-submit header `X-CSRF-Token` required on every non-GET. |
| API/CLI/MCP | `Authorization: Bearer hx_<256-bit>`; scopes `read`, `write`, `login` (providers: `POST /accounts/{id}/login-url` only), optional expiry. Of `/auth/*` tokens may call only `/auth/me`. The owner can copy a token again from the panel (`POST /auth/tokens/{id}/reveal`, signed-in session only). |
| Login link | `POST /accounts/{id}/login-url` (providers for customers; a customer for themselves, session only) returns a single-use link (2 min; a signed-in user may choose up to a year or no expiry) to the customer port; its secret is in the URL fragment and is exchanged with `POST /auth/login-link` for a 30-minute impersonated session. `DELETE` on the same path withdraws the caller's unused links. |
| 2FA | TOTP (RFC 6238) + 10 single-use recovery codes; admins can require it per role. |
| Ports | 2087 serves `/admin/*` and `/reseller/*` + user routes for those roles; 2083 serves user routes only. Role is enforced server-side regardless of port. |

## Authorization model
RBAC + ownership: `can(actor, action, resource)` is a single policy function (`internal/auth/policy`) called by every handler; no handler checks roles ad hoc.
- **admin**: everything.
- **reseller**: resources of users where `users.parent_id = reseller.id`, within `reseller_limits`; cannot see other resellers or server internals.
- **user**: resources where `user_id = self`.
- **Impersonation**: `POST /admin/impersonate/{user_id}` (admin; reseller for own customers if allowed) creates a session with `impersonator_id`. Every audit row carries both ids, UI shows a persistent banner, sensitive actions (change password/2FA/delete account/API tokens) are blocked while impersonating, sessions are short (30 min).

## Resource overview

| Area | Endpoints (excerpt) | Min role |
|---|---|---|
| Auth | `POST /auth/login`, `/auth/logout`, `/auth/totp/{enroll,verify}`, `/auth/password`, `GET /auth/me`, `/auth/tokens` CRUD | any |
| Usage | `GET /usage`, `GET /usage/live`, `GET /accounts/{id}/usage`, `POST /accounts/{id}/usage/refresh` (`?month=YYYY-MM`) | user |
| Accounts | `GET/POST /accounts`, `GET/PATCH/DELETE /accounts/{id}`, `POST /accounts/{id}/{suspend,unsuspend}` | reseller |
| Packages | `/packages` CRUD | reseller |
| New hosting account | `POST /accounts` needs `domain`, created as the primary domain | reseller |
| Resellers | `/reseller-packages` CRUD; `PATCH /accounts/{id} {"reseller_package_id"}` | admin |
| Reseller limits | `GET /accounts/{id}/reseller` | reseller (own), admin |
| Domains | `/domains` CRUD (type=primary/addon/subdomain/alias), `/domains/{id}/{redirects,php,error-pages,protected-dirs,hotlink,docroot}` | user |
| SSL | `/domains/{id}/certificates`, `POST …/issue`, `POST …/upload`, `POST …/self-signed` | user |
| DNS | `/dns/zones`, `/dns/zones/{id}/records` CRUD, `POST …/dnssec`, `/dns/templates`, `/dns/cluster` (admin) | user/admin |
| Databases | `/databases`, `/db-users`, `POST /db-grants`, `…/{id}/{export,import,optimize,repair}`, `POST /databases/{id}/sso` | user |
| Files | `GET/POST/PATCH/DELETE /files`, `POST /files/upload/{session}` (chunked, resumable), `/files/{archive,extract,chmod,search,trash,usage}`, `/files/content` | user |
| FTP/SSH | `/ftp-accounts`, `/ssh-keys`, `PATCH /accounts/{id}/shell` | user (shell: admin/package) |
| Mail | `/mail/domains`, `/mail/mailboxes`, `/mail/aliases`, `/mail/autoresponders`, `/mail/lists`, `POST /mail/webmail-sso`, `/mail/queue` (admin), `GET /mail/deliverability/{domain}` | user |
| Apps | `/apps` CRUD, `POST /apps/{id}/{start,stop,restart,deploy,install,run-script}`, `GET /apps/{id}/logs` (SSE), `POST /hooks/git/{app_id}` (HMAC) | user |
| Backups | `/backups/destinations`, `/backups/schedules`, `/backups/runs`, `POST /backups/runs/{id}/restore` | user (+admin server-wide) |
| Cron | `/cron` CRUD | user |
| Security | `/security/firewall`, `/security/ip-blocks`, `/security/scans`, `/security/fail2ban`, `PATCH /domains/{id}/waf` | admin (ip-blocks/scans/waf: user) |
| Server | `/server/{stats,services,processes,logs,updates,hostname,timezone,ips,software,settings,branding,license}`, `POST /server/services/{name}/{start,stop,restart}`, `POST /server/panel-update` | admin |
| Dev | `/webhooks`, `/installers`, `POST /domains/{id}/staging`, `GET /analytics/{domain}` | user |
| Meta | `/jobs`, `/events`, `/audit` (scoped), `/openapi.yaml` | any |

## Phase 3 notes (domains, SSL, files)
- **Acting for a customer:** administrators and resellers add `?account_id=<id>` to `/domains` and `/files/*`; the usual policy applies (a reseller only reaches its own customers; anything else is `404`).
- **Declarative domains:** every change updates the database, then re-applies the whole vhost. If the agent rejects it, the change is reverted (or the domain is marked `error` with the reason, and `POST /domains/{id}/sync` retries). `422` is returned for invalid input **before** anything is stored.
- **Uploads:** `POST /files/upload?path=&upload_id=&offset=&final=true|false&overwrite=` with a raw body of at most 512 KiB per request; the last chunk commits atomically. `POST /files/upload/abort` discards a partial upload. Downloads are streamed with `Content-Disposition: attachment`.
- **Editor:** `GET/PUT /files/content` handles text up to 768 KiB (larger or binary files use upload/download).
- **Certificates:** `POST /domains/{id}/certificate/{issue|upload|self-signed}`, `PATCH` (auto-renew), `DELETE` (re-applies the vhost without HTTPS first). Let's Encrypt needs the domain to be `active` and publicly reachable on port 80. The ACME contact address is the domain owner's account e-mail; `acme.email` (else the first administrator's address) is used only when the owner's address is invalid. Settings `acme.email`, `acme.directory_url`, `acme.ca_file` live under `PUT /server/settings` (admin).
- **Trash:** deletes are recoverable (`/files/trash`, `/files/trash/restore`, `/files/trash/empty`) unless `permanent: true`.

## Phase 4 notes (databases, DNS, FTP, SSH)
- **Acting for a customer:** `?account_id=<id>` works on every list/create endpoint below, as in Phase 3; resources addressed by id are looked up through the actor's accounts (`404` otherwise).
- **Databases:** `GET/POST /databases`, `DELETE /databases/{id}`, `POST /databases/{id}/{check|optimize|repair|export|import}`; `POST/PATCH/DELETE /db-users`, `PUT /db-users/{id}/grants` (replaces the set; privileges from a closed list); `POST/DELETE /db-remote-hosts` (IPv4/CIDR only, never `0.0.0.0/0`); `POST /server/mariadb-remote` (admin). `POST /databases/sso` is cookie-session only and returns `{url, token, expires_in}`: the UI POSTs `token` to `url`.
- **DNS:** `GET /dns/zones`, `GET/POST /dns/zones/{id}/records`, `PUT/DELETE .../records/{rid}` (system records are `403`), `POST .../dnssec {enabled}` (returns DS), `POST .../sync`; admin: `GET/PUT /dns/template`, `GET/POST/DELETE /dns/cluster`. Zones appear and disappear with domains. Settings `dns.enabled|ip|ip6|ns1|ns2|hostmaster` via `PUT /server/settings` (a change of `ip|ip6|ns1|ns2` publishes every zone again). Admin, session only, not while impersonating: `GET/PUT /server/names {hostname,ns1,ns2}` sets the system host name and the nameservers, keeps address records for the three names in hosted zones, publishes every zone and returns `warnings`. Same access: `GET /server/certificate` shows the server's own certificate; `POST /server/certificate {email}` gets a Let's Encrypt certificate for the host and mail names and installs it for panel, phpMyAdmin, webmail, FTP and mail; renewal is automatic afterwards. Wildcard certificates: `POST /domains/{id}/certificate/issue {"wildcard":true}` (DNS-01).
- **FTP/SSH:** `GET/POST /ftp-accounts`, `PATCH/DELETE /ftp-accounts/{id}`; `GET/POST /ssh-keys`, `POST /ssh-keys/generate` (private key returned **once**, cookie session only), `PATCH/DELETE /ssh-keys/{id}`; `PATCH /accounts/{id}/shell {"mode":"none|jailed"}` (admin, or a reseller whose package allows it).
- Every mutation is declarative: it is stored, applied by the agent, and reverted (or the row removed) if the agent refuses; invalid input is `422` before anything is stored.

## Example

```http
POST /api/v1/domains
Cookie: __Host-hx_session=…   X-CSRF-Token: …   Idempotency-Key: 7f1…
{"name":"example.com","type":"addon","docroot":"domains/example.com/public_html","php_version":"8.3"}

202 Accepted
{"domain":{"id":42,"name":"example.com","status":"pending"},"job_id":913}
```
```http
422 Unprocessable Entity  (application/problem+json)
{"type":"urn:hostrix:error:validation","title":"Validation failed","status":422,
 "errors":[{"field":"docroot","code":"path_escape","detail":"must stay inside your home directory"}]}
```

## Webhooks
Outbound `POST` with `X-Hostrix-Signature: sha256=<hmac>` and `X-Hostrix-Timestamp`; HTTPS targets only; SSRF protection (resolve then block private/link-local/loopback ranges unless admin allow-listed); retries with backoff, tracked in `webhook_deliveries`. Events: `account.*`, `domain.*`, `cert.*`, `backup.*`, `app.deploy.*`.

## CLI (`hostrixctl`)
Generated from OpenAPI: `hostrixctl domains add example.com --php 8.3`, `--output json|table`, config in `~/.config/hostrixctl`, token from env `HOSTRIX_TOKEN`. `hostrixctl local {reconcile,doctor,reset-admin,version}` talks to the agent socket and requires root.
