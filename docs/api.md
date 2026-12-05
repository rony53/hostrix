# Hostrix API and MCP

Everything the panel does for accounts and websites is available over a REST API, and the panel is
also an MCP server, so an AI assistant can manage a hosting account.

The same text is in the panel under **API Documentation**.

## Basics

- Base address: `https://server.example.com:2087/api/v1`. Customers may use port `2083`; administrators and resellers must use `2087`.
- Use the server's host name after getting its [certificate](../README.md#ssl-certificate-of-the-server). With the self-signed certificate, pass `--cacert /etc/hostrix/tls/panel.crt` to curl.
- JSON in, JSON out. Errors are `application/problem+json` with `code` and `detail`.
- Authenticate with an API token: `Authorization: Bearer hx_...`.

## Tokens

Create them in the panel under **API & MCP**. A token acts as the account that made it, with these rights:

| Scope | Allows |
|---|---|
| `read` | see settings, usage and files |
| `write` | create, change and delete |
| `login` | make sign-in links for customers (administrators and resellers only). `write` does not include it. |

Tokens cannot change passwords, two-factor settings or other tokens, and cannot install or update server software.

```sh
export HX=https://server.example.com:2087/api/v1
export AUTH="Authorization: Bearer hx_..."
```

## Hosting server tasks

Typical for a billing system or your own website.

```sh
# hosting plans and their ids
curl -H "$AUTH" $HX/packages

# create a hosting account with its primary domain (password: at least 12 characters)
curl -H "$AUTH" -H "Content-Type: application/json" $HX/accounts \
  -d '{"username":"alice","email":"alice@example.com","password":"a-long-random-password","package_id":1,"domain":"example.com"}'

# add another domain for account 5
curl -H "$AUTH" -H "Content-Type: application/json" "$HX/domains?account_id=5" \
  -d '{"name":"example.net","type":"addon"}'

# change plan, suspend, reactivate, delete
curl -H "$AUTH" -X PATCH -H "Content-Type: application/json" $HX/accounts/5 -d '{"package_id":2}'
curl -H "$AUTH" -X POST -H "Content-Type: application/json" $HX/accounts/5/suspend -d '{"reason":"unpaid"}'
curl -H "$AUTH" -X POST $HX/accounts/5/unsuspend
curl -H "$AUTH" -X DELETE $HX/accounts/5
```

### Users, databases and DNS

Add `?account_id=5` to act on a customer. Lists (`GET` on the same address) give you the ids.

```sh
J="Content-Type: application/json"

# FTP user limited to one folder, and an SSH key
curl -H "$AUTH" -H "$J" "$HX/ftp-accounts?account_id=5"   -d '{"name":"dev","password":"a-long-random-password","home_subdir":"domains/example.com/public_html"}'
curl -H "$AUTH" -H "$J" "$HX/ssh-keys?account_id=5" -d '{"label":"laptop","public_key":"ssh-ed25519 AAAA..."}'

# database, database user, and what the user may do
curl -H "$AUTH" -H "$J" "$HX/databases?account_id=5" -d '{"name":"shop"}'
curl -H "$AUTH" -H "$J" "$HX/db-users?account_id=5" -d '{"name":"shopuser","password":"a-long-random-password"}'
curl -H "$AUTH" -X PUT -H "$J" $HX/db-users/3/grants -d '{"grants":[{"database_id":7,"privileges":["SELECT","INSERT","UPDATE","DELETE"]}]}'

# e-mail: turn it on for domain 12, then add a mailbox
curl -H "$AUTH" -X POST $HX/mail/domains/12
curl -H "$AUTH" -H "$J" "$HX/mail/mailboxes?account_id=5" -d '{"domain_id":12,"local_part":"info","password":"a-long-random-password","quota_mb":500}'

# DNS record in zone 4
curl -H "$AUTH" -H "$J" $HX/dns/zones/4/records -d '{"name":"www2","type":"A","content":"192.0.2.10","ttl":3600}'
```

### Log in with a URL

```sh
curl -H "$AUTH" -X POST $HX/accounts/5/login-url
# {"url":"https://server.example.com:2083/login-link#...","expires_at":"2026-12-03T10:02:00.000Z"}
```

`DELETE $HX/accounts/5/login-url` withdraws the unused links you made for that account (for one sent
to the wrong place).

Redirect the customer's browser to `url`. It needs a token with the `login` scope.

A customer can also make a link to their own account in the panel (API and MCP page). That needs
their signed-in session, not an API token, and the session the link opens cannot make further links
or change the password, two-factor or tokens.

- The link works **once**, and for **2 minutes** unless a longer time is asked for. With an API token
  it is always 2 minutes: make it when the customer clicks.
- A signed-in user may send `{"expires_in_minutes": 1440}` (up to 525600), or `0` for a link that
  does not expire (`expires_at` is then `null`). `GET` lists your unused links to the account;
  `DELETE` withdraws them, or one with `?link=<id>`. Changing the password, turning on two-factor
  or suspending the account removes them.
- Only customer accounts that are active. A reseller reaches only its own customers, and only if allowed to sign in as them.
- No password or two-factor code is asked: whoever opens the link is in the account.
- The session lasts 30 minutes, is recorded in the audit log with both names, and cannot change the password, two-factor settings or API tokens.
- The address in the link uses the host name you called the API with, so call it by the name your customers can reach.

### Disk and bandwidth use

```sh
curl -H "$AUTH" "$HX/usage?month=2026-12"             # every account you manage
curl -H "$AUTH" $HX/usage/live                        # CPU, memory and processes right now
curl -H "$AUTH" "$HX/accounts/5/usage?month=2026-12"  # one account, with traffic per day
curl -H "$AUTH" -X POST $HX/accounts/5/usage/refresh  # measure now
```

```json
{"usage":{"account_id":5,"username":"alice","status":"active",
  "disk":{"files_bytes":73400320,"mail_bytes":1048576,"databases_bytes":2097152,"total_bytes":75497472,
          "inodes":1840,"limit_mb":1024,"measured_at":"2026-12-03T09:00:12.000Z"},
  "bandwidth":{"month":"2026-12","bytes":5368709,"limit_mb":10240,"days":[{"day":"2026-12-03","bytes":5368709}]}}}
```

- Collected every hour. A customer can force a new measurement at most once a minute.
- `files_bytes` is the sum of file sizes in the home directory (including mail and backups kept there). `total_bytes` adds the databases.
- Bandwidth is the size of the responses the web server sent for the account's domains, per day in UTC. Request uploads, protocol overhead, e-mail, FTP, SSH and database traffic are not counted. Traffic of a domain removed before the next hourly run is lost.
- `limit_mb` is the plan's limit, `0` meaning unlimited. Nothing is suspended automatically when bandwidth goes over it.

## Endpoints

Administrators and resellers add `?account_id=<id>` to act on a customer.

| Area | Endpoints |
|---|---|
| Who am I | `GET /auth/me` |
| Accounts | `GET/POST /accounts`, `GET/PATCH/DELETE /accounts/{id}`, `POST /accounts/{id}/suspend`, `/unsuspend`, `/login-url` (`DELETE` withdraws unused links) |
| Packages | `GET/POST /packages`, `GET/PUT/DELETE /packages/{id}` |
| Reseller packages (administrators) | `GET/POST /reseller-packages`, `PUT/DELETE /reseller-packages/{id}` |
| Reseller limits | `GET /accounts/{id}/reseller` (limits and allocation; the reseller itself or an administrator) |
| Usage | `GET /usage`, `GET /usage/live`, `GET /accounts/{id}/usage`, `POST /accounts/{id}/usage/refresh` |
| Domains | `GET/POST /domains`, `GET/PATCH/DELETE /domains/{id}`; below a domain: `/redirects`, `/php`, `/error-pages`, `/protected-dirs`, `/certificate` (`/issue`, `/upload`, `/self-signed`) |
| DNS | `GET /dns/zones`, `GET/POST /dns/zones/{id}/records`, `PUT/DELETE /dns/zones/{id}/records/{rid}`, `POST /dns/zones/{id}/dnssec` |
| Databases | `GET/POST /databases`, `DELETE /databases/{id}`, `POST /db-users`, `PUT /db-users/{id}/grants` |
| FTP and SSH | `GET/POST /ftp-accounts`, `PATCH/DELETE /ftp-accounts/{id}`, `GET/POST /ssh-keys` |
| E-mail | `GET /mail`, `POST/DELETE /mail/domains/{id}`, `POST /mail/mailboxes`, `PATCH/DELETE /mail/mailboxes/{id}` |
| Forwarders, replies, spam, lists | `GET /mail/features`; below `/mail/domains/{id}`: `PUT/DELETE /forwarders/{name}` (`destinations`, `keep_copy`), `PUT/DELETE /lists/{name}` (`members`, `restricted`), `PUT/DELETE /replies/{autoresponder\|vacation}/{name}` (`subject`, `body`, `interval_days`, for vacation `starts`, `ends` as `YYYY-MM-DD`), `PUT /spam` (`action` `off`\|`junk`\|`delete`, `level` 2-14, `allow`, `block`). `409 mail_outdated` means an administrator has to update the mail server first. |
| Files | `GET /files/list`, `GET/PUT /files/content`, `GET /files/download`, `POST /files/{upload,mkdir,move,copy,delete,chmod,archive,extract}` |
| Applications | `/apps`, `/git`, `/cron-jobs`, `/backups` |
| Server (administrators) | `GET /server/stats`, `GET /server/services`, `GET/PUT /server/settings` |
| Server protection (administrators, browser sign-in only, no API tokens) | `GET/PUT /server/firewall`, `POST /server/firewall/confirm`, `/revert`, `POST/DELETE /server/firewall/blocks`, `GET /server/guards`, `POST /server/guards/install`, `POST /server/guards/{tool}/power`, `PUT /server/guards/fail2ban`, `PUT /server/guards/modsecurity` |
| Web firewall per website (browser sign-in only, no API tokens; whoever manages the domain) | `GET /waf?account_id=`, `PUT /domains/{id}/waf` with `{"enabled": false}` |

### Creating accounts

- `domain` is required for role `user` and refused for other roles. It becomes the primary domain; the answer holds it as `domain` next to `account`.
- A name already hosted on the server answers `409` with code `domain_taken`. If the web server cannot be set up for the domain, no account is left behind.

### Reseller packages

- Fields: `name`, `max_accounts`, `max_disk_mb`, `max_bandwidth_mb` (`0` = unlimited), `allow_overcommit`, `can_manage_packages`, `can_impersonate`.
- Give one to a reseller with `reseller_package_id` on `POST /accounts` (role `reseller`) or `PATCH /accounts/{id}`; `0` removes it, which leaves the reseller unlimited. Editing a package changes all its resellers; a package in use cannot be deleted.
- Disk and bandwidth limits cap the sum of the hosting packages of the reseller's customers, so a hosting package with an unlimited value cannot be used under a limit. `allow_overcommit` switches both caps off. Going over answers `403 quota_exceeded`. Existing accounts are kept when a limit is lowered.
- Without `can_manage_packages` a reseller cannot create or change hosting packages; it uses its own earlier ones and the administrators' packages that have shared isolation and no shell access.

More behaviour is described in [api-design.md](api-design.md) in the Hostrix repository.

## MCP: connect an AI assistant

The panel speaks MCP (Streamable HTTP) at `/mcp` on both panel ports. Each user connects with their own token, and can do through the assistant exactly what that token can do through the API.

1. Sign in to the panel, open **API & MCP**, create a token (add **Write** if the assistant should change things).
2. Add the server to the assistant. In Claude Code:

```sh
claude mcp add --transport http hostrix https://server.example.com:2083/mcp --header "Authorization: Bearer hx_..."
```

Other clients that support Streamable HTTP with a header:

```json
{"mcpServers":{"hostrix":{"type":"http","url":"https://server.example.com:2083/mcp","headers":{"Authorization":"Bearer hx_..."}}}}
```

The client must trust the panel's certificate, so get the server certificate first. Clients that only offer OAuth sign-in cannot connect.

### Tools

Only the tools that the account's role and the token's scopes permit are offered.

| Area | Tools |
|---|---|
| Account | `whoami`, `get_usage`, `refresh_usage` |
| Providers | `list_accounts`, `get_account`, `create_account`, `change_account_package`, `suspend_account`, `unsuspend_account`, `delete_account`, `list_packages`, `list_usage`, `create_login_url` |
| Websites | `list_domains`, `get_domain`, `create_domain`, `update_domain`, `delete_domain`, `issue_ssl_certificate`, `list_php_versions` |
| DNS | `list_dns_zones`, `list_dns_records`, `add_dns_record`, `update_dns_record`, `delete_dns_record` |
| Databases | `list_databases`, `create_database`, `delete_database`, `create_database_user`, `set_database_grants` |
| Users and e-mail | `list_ftp_accounts`, `create_ftp_account`, `delete_ftp_account`, `list_ssh_keys`, `add_ssh_key`, `list_mail`, `enable_mail_for_domain`, `create_mailbox`, `update_mailbox`, `delete_mailbox` |
| Files and jobs | `list_files`, `read_file`, `write_file`, `create_folder`, `delete_files`, `list_cron_jobs`, `create_cron_job`, `delete_cron_job`, `list_apps`, `control_app`, `list_backups`, `create_backup`, `restore_backup` |
| Administrators | `get_server_stats`, `list_services` |
| Everything else | `api_request` calls any other `/api/v1` endpoint |

### Be careful

An assistant reads text that others may have written (file contents, DNS records). Such text can try to give it instructions. Give a token only the scopes you need, let your client ask before tools marked destructive, set an expiry, and delete tokens you no longer use.
