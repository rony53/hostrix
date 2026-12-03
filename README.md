# Hostrix

Open-source web hosting control panel (cPanel/WHM/DirectAdmin class) for Linux.
Go API + root agent + React UI, SQLite panel database, AGPL-3.0.

> **Work in progress, not production ready.** Use it on a test server.
> On a real test system the web hosting, MariaDB, phpMyAdmin and most DNS checks have passed. Disabling DNSSEC, FTP, SSH/SFTP,
> suspension of those logins, Phase 4 account cleanup and the panel updater have not been verified end to end.

## Features

| Area | What works today |
|---|---|
| Accounts | administrators, resellers and customers, hosting packages with limits, two-factor login |
| Websites | primary, addon, subdomain and alias domains, Nginx, per-account PHP-FPM, redirects, error pages, hotlink and password protection |
| SSL | self-signed, custom, Let's Encrypt with auto-renewal, wildcard certificates (with Hostrix DNS) |
| Files | web file manager with editor, archives and trash |
| Databases | MariaDB databases and users, import/export, phpMyAdmin single sign-on (see Known issues) |
| DNS | PowerDNS zones and records, DNSSEC, secondary servers |
| Access | FTP over TLS, SFTP and an optional jailed shell with SSH keys |
| Node.js apps | run as sandboxed services with their own port, npm install, environment variables, logs, connected to a domain |
| Git deploy | pull a branch into a site over SSH (generated deploy key) or HTTPS; deploy on push with a GitHub, Gitea or GitLab webhook; Node.js apps in that folder are reinstalled and restarted |
| Backups | websites and databases, on demand or daily/weekly, download and restore (stored on the server, in the account's home) |
| Scheduled jobs | cron-style schedules, run as sandboxed systemd timers under the account's resource limits |
| Panel | tiled dashboards for administrators and customers, update from signed GitHub releases |
| E-mail (new, untested on a real server) | mailboxes on your domains over IMAP, POP3 and SMTP, with DKIM, SPF and DMARC records, and Roundcube webmail with one-click sign-in from the panel; install with `--mail` |

Not built yet: forwarders, auto-replies, mailing lists and the mail queue screen.

Each website lives in:

```
/home/<username>/domains/<domain>/public_html
```

A new primary, addon or subdomain starts with a preview page (`index.html`) in that folder. Upload your own files to replace it.

## Requirements

- Ubuntu 24.04, x86_64, **fresh install** (Hostrix reconfigures Nginx, PHP, MariaDB, DNS, FTP and SSH)
- Root access, 2 GB RAM recommended (1 GB minimum, with swap for building)
- Take a snapshot first: there is no uninstaller yet

Debian 13 and AlmaLinux/Rocky 9 are design targets but untested.

## Install

Run on the server as root (`sudo -i`):

```bash
apt update && apt install -y git make
snap install go --classic
snap install node --classic --channel=22
git clone https://github.com/rony53/hostrix.git /root/hostrix
cd /root/hostrix
make web build
./dist/hostrix-agent install --bin-dir ./dist
```

If snap is not available, or the shell says `go: not found`, you can install Go from Ubuntu's packages instead of
`snap install go --classic`:

```bash
apt update && apt install -y golang-go
go env -w GOTOOLCHAIN=auto
```

Ubuntu's Go is older than Hostrix needs; the second line lets it download the required version on the first build.

**Node.js applications** need `/usr/bin/node` and `/usr/bin/npm`, which the snap package does not provide. To install
Node.js 22 from NodeSource:

```bash
apt update && apt install -y curl ca-certificates
curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
apt install -y nodejs
node -v && npm -v
```

This runs NodeSource's setup script as root and adds their package repository, so use it only if you trust that
source. NodeSource's `nodejs` already includes `npm`: do not also install Ubuntu's `npm` package, the two conflict.

The installer prints the `admin` password **once**. Save it.

DNS hosting is enabled automatically with the server's IPv4 address and placeholder nameservers (`ns1.<hostname>`),
so every domain you add gets a DNS zone. Replace the placeholders under **Server Manager → Server Name & Nameservers**, or install with `--no-dns` to leave it off.

### Server name and nameservers

On **Server Manager → Server Name & Nameservers** an administrator sets the server host name, `ns1` and `ns2`. **Save**:

- changes the system host name (certificates and mail settings are not changed),
- publishes every DNS zone again with the new nameservers,
- adds address records for the three names when their domain is hosted on this panel. Records you made yourself are left alone and listed as a warning.

You still have to do this outside the panel:

1. At your domain registrar, register `ns1` and `ns2` (glue records, or "child nameservers") with the server's IP address.
2. At the registrar of each domain, set its nameservers to `ns1` and `ns2`.
3. At your server provider, set reverse DNS (PTR) for the IP to the server host name.
4. Allow port 53 (TCP and UDP) in your firewall.

#### SSL certificate of the server

The same page has **Get Let's Encrypt certificate**. It covers the server host name and, when a mail server is installed, the mail server's name, and is used by the panel, phpMyAdmin, webmail, FTP and mail. Before you press it:

- set a full host name (such as `server.example.com`),
- point that name (and the mail name) to this server in public DNS,
- keep port 80 open.

If Let's Encrypt refuses any name, nothing changes and the reason is shown. After the first certificate the panel renews it by itself. Then open the panel as `https://server.example.com:2087`. For `hostrixctl` with an API token, set `HOSTRIX_URL` to that address and drop `--ca-file`.

An address typed without `https://`, such as `server.example.com:2083`, is sent to HTTPS by the panel ports (2083, 2087). phpMyAdmin (2096) and webmail (2095) do the same once the [upgrade command](#upgrade-to-the-latest-version) has rewritten their web server settings.

DNS changes can take up to a day or two to be seen everywhere. If both nameservers are this one server, DNS stops when it stops; add a secondary server for real redundancy.

On a panel installed before this feature, the screen arrives with the normal panel update.

If the build is `Killed`, the server ran out of memory:

```bash
fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
```

There is no `curl | bash` installer yet.

## E-mail

E-mail is optional and supported on Ubuntu 24.04 only. On an installed panel an administrator can press **Install mail server** on the E-mail page. Or add `--mail` to the install or upgrade command:

```bash
./dist/hostrix-agent install --bin-dir ./dist --force --mail
```

(On a new server leave out `--force`. On an installed server, update the code first with the [upgrade command](#upgrade-to-the-latest-version): `--force` with a `hostrix-agent` from version 1.1.38 or earlier [replaces the secret keys](docs/recover-keys.md).) Then, in the panel, open **E-mail Accounts**, turn e-mail on for a domain and create mailboxes.

Before you rely on it:

- Your provider must allow **port 25**, both incoming and outgoing. Many VPS providers block it until you ask.
- Set **reverse DNS (PTR)** for the server's IP to the server's hostname, at your provider.
- Use a server with at least 2 GB RAM.
- Open the ports: `ufw allow 25,465,587,993,995,143,110/tcp`
- The mail certificate is self-signed (`/etc/hostrix/mail/`), so mail programs warn once.
- Websites send mail by signing in to a mailbox over SMTP (port 587). PHP `mail()` and local `sendmail` are refused for hosting accounts.
- Each mailbox may send 200 messages per hour. The per-package sending limit is not applied yet.
- Hostrix backups do not include mailboxes yet.
- An upgrade without `--mail` leaves an existing mail setup as it is.
- Versions before webmail was added set up Rspamd so that all mail was refused with "try again later". Installing webmail, or running the upgrade command with `--mail`, corrects it.

### Webmail

Roundcube (Ubuntu's package) comes with the mail server: with `--mail`, or after **Install mail server** in the panel. On a server that already has mail, an administrator presses **Install webmail** on the E-mail page.

- Address: `https://SERVER_IP:2095`. Open the port: `ufw allow 2095/tcp`. It uses the panel's self-signed certificate.
- Mailbox users sign in with the full address and the mailbox password.
- The account that owns a mailbox can also press **Open webmail** beside it. Hostrix then makes a temporary password for that one mailbox, accepted only from the server itself, for at most 8 hours. Administrators and resellers cannot open a customer's mail this way.
- Roundcube comes from Ubuntu's `universe` repository. It is updated with the server's other packages when Ubuntu publishes a fix, but Ubuntu does not promise security fixes for `universe` packages without Ubuntu Pro.
- A Roundcube that you set up yourself on this server is left alone; Hostrix then does not add its webmail.
- Not included yet: mail filters, auto-replies, changing the password inside webmail, removing webmail.

## Sign in

| Who | Address |
|---|---|
| Administrators and resellers | `https://SERVER_IP:2087` |
| Customers | `https://SERVER_IP:2083` |

The browser warns about the self-signed certificate. After signing in, change the password and turn on 2FA.

First steps: **Hosting Packages** (create a package) → **Accounts** (create a customer) → **Domains** (add a site) → **File Manager** (upload to `public_html`).

## Firewall

If you use ufw (allow your SSH port first):

```bash
ufw allow 22/tcp && ufw allow 80,443,2083,2087,2095,2096,21/tcp && ufw allow 30000:30100/tcp && ufw allow 53 && ufw enable
```

| Port | Used for |
|---|---|
| 22 | SSH and SFTP |
| 80, 443 | websites |
| 2083 / 2087 | customer / admin panel |
| 2095 | webmail (only with e-mail) |
| 2096 | phpMyAdmin |
| 21, 30000-30100 | FTP over TLS |
| 53 | DNS |

## Upgrade to the latest version

Anyone with root access to the server can upgrade it from GitHub.

**1.** Log in to the server and become root:

```bash
sudo -i
```

**2.** Run this one command. It takes a few minutes and stops at the first error; if the build fails, the running panel is not touched.

```bash
cd /root/hostrix && git fetch origin && git reset --hard origin/main && make web build && systemctl stop hostrix-api hostrix-agent && ./dist/hostrix-agent install --bin-dir ./dist --force
```

If it says `go: not found`, this shell does not have Go on its search path: run `export PATH=$PATH:/snap/bin:/usr/local/go/bin` and try again. If Go is not installed at all, run `apt update && apt install -y golang-go && go env -w GOTOOLCHAIN=auto`. If the installer itself fails, the panel has already been stopped: bring the previous version back with `systemctl start hostrix-agent hostrix-api`.

**3.** Check that everything is running (each line should say `active`):

```bash
systemctl is-active hostrix-agent hostrix-api nginx mariadb pdns pure-ftpd ssh
```

**4.** Press **Ctrl+F5** in the browser.

| Kept | Replaced or lost |
|---|---|
| accounts, passwords, domains, databases, website files, saved DNS settings | local edits in `/root/hostrix` |
| the secret keys `/etc/hostrix/master.key` and `agent.key`, so two-factor logins, mail signing keys and other encrypted data stay readable | manual changes to the nginx, PHP, MariaDB, PowerDNS, Pure-FTPd, SSH and mail files that Hostrix manages |
| `/etc/hostrix/hostrix.toml`, including your own changes | the Hostrix service files |
| the panel and FTP certificates (a self-signed one is renewed when it has under 30 days left or does not cover a new `--hostname`) | internal passwords between Hostrix and PowerDNS or phpMyAdmin (renewed, nothing to do) |

To get a new self-signed panel certificate, delete `/etc/hostrix/tls/panel.crt` and `panel.key` before running the command.

**Versions up to 1.1.38 replaced the keys, `hostrix.toml` and the certificates on `--force`.** The command above downloads the new code first, so it is safe. Never run `--force` with an older copy of `hostrix-agent`. If you already did, see [Recovering from replaced keys](docs/recover-keys.md).

If `/root/hostrix` does not exist (the server was installed from copied programs), download it first, then run the command in step 2:

```bash
apt update && apt install -y git make && snap install go --classic && snap install node --classic --channel=22 && git clone https://github.com/rony53/hostrix.git /root/hostrix
```

Take a server snapshot before upgrading if the panel hosts anything you care about: an upgrade is not rolled back automatically.

## Update from the panel

Administrators can open **Update Hostrix** and install a newer **signed release** with one click.
Creating a release by hand on the website does **not** show an update.

**Automatic releases:** run `powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -InitCI` once, commit and
push `internal/selfupdate/release_signers`, and upgrade each server once. From then on every push to `main` that
passes the tests is published as a new version, and administrators see it on their dashboard.
Read the security trade-off in [docs/updates.md](docs/updates.md).

**Releases from your PC** (without `-InitCI`, pushing code alone shows no update):

1. Once, on the publisher's Windows PC (needs OpenSSH, GitHub CLI, and Docker Desktop or a Linux build server):
   `powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Init`
2. Commit and push `internal/selfupdate/release_signers`, then update the server by hand once so it knows the key.
3. For every new version:
   `powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Version 1.0.1 -Notes "What changed"`
   Without Docker, add `-BuildServer user@host`: the release is built and tested on that Linux server
   over SSH (no root needed; it needs git, make, Go and Node.js) and signed on your PC.
4. In the panel of each server: **Update Hostrix** → enter your password → **Update**.

Details, rollback and limits: [docs/updates.md](docs/updates.md).

If you run your own fork, create your own key: whoever holds the signing key can run code as root on servers that trust it.

## Troubleshooting

```bash
/usr/local/hostrix/bin/hostrixctl local doctor
systemctl is-active hostrix-agent hostrix-api nginx mariadb pdns pure-ftpd ssh
journalctl -u hostrix-agent -u hostrix-api -n 50 --no-pager
/usr/local/hostrix/bin/hostrixctl local reset-admin --disable-2fa   # new admin password
```

| Problem | Fix |
|---|---|
| "your package allows N domains" | **Hosting Packages** → **Edit** the package and raise the limit (0 = unlimited) |
| "you do not have permission" right after using another account | sign out and sign in again |
| Let's Encrypt fails | the domain must point to this server and port 80 must be reachable from the internet |
| Install stopped partway | fix the cause and run the install command again with `--force` |
| "cannot decrypt" or "message authentication failed" after a reinstall | the master key was replaced: [Recovering from replaced keys](docs/recover-keys.md) |

## Known issues

- **Open phpMyAdmin** is likely blocked by the panel's `form-action` security policy, because phpMyAdmin runs on another port.
- Domains added while DNS hosting was off have no zone; remove and re-add them.
- Addon-domain ownership is not verified.
- Panel updates replace only the three Hostrix programs, not system service configuration.

## Develop

```bash
make web          # build the UI (Node 22+)
make test         # go test -race ./...   (Go 1.26+)
make build        # static binaries in ./dist (linux/amd64)
make integration  # real install + API flow in a systemd Ubuntu 24.04 container (needs Docker)
```

On Windows, `test/dev/devpanel.sh` starts a throw-away panel in Docker for the UI dev server.

## Docs

| Doc | |
|---|---|
| [Architecture](docs/architecture.md) | components, protocol, isolation, phase map |
| [Install guide](docs/install-guide.md) | what the installer does, recovery |
| [Updates](docs/updates.md) | signed releases and the Update button |
| [Test plan](docs/test-plan.md) | layers, security cases, gaps |
| [Folder structure](docs/folder-structure.md) | repository and runtime layout |
| [DB schema](docs/db-schema.md) · [migrations](db/migrations) | |
| [API design](docs/api-design.md) | |
| [Security model](docs/security-model.md) | risks and mitigations |

## License

[AGPL-3.0](LICENSE)
