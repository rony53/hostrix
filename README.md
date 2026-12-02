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
| Scheduled jobs | cron-style schedules, run as sandboxed systemd timers under the account's resource limits |
| Panel | tiled dashboards for administrators and customers, update from signed GitHub releases |

Not built yet: e-mail (Phase 5); Node.js apps, Git deploy and backups (rest of Phase 6).

Each website lives in:

```
/home/<username>/domains/<domain>/public_html
```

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

The installer prints the `admin` password **once**. Save it.

DNS hosting is enabled automatically with the server's IPv4 address and placeholder nameservers (`ns1.<hostname>`),
so every domain you add gets a DNS zone. Replace the placeholders under **DNS Records → DNS server settings**, or install with `--no-dns` to leave it off.

If the build is `Killed`, the server ran out of memory:

```bash
fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
```

There is no `curl | bash` installer yet.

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
ufw allow 22/tcp && ufw allow 80,443,2083,2087,2096,21/tcp && ufw allow 30000:30100/tcp && ufw allow 53 && ufw enable
```

| Port | Used for |
|---|---|
| 22 | SSH and SFTP |
| 80, 443 | websites |
| 2083 / 2087 | customer / admin panel |
| 2096 | phpMyAdmin |
| 21, 30000-30100 | FTP over TLS |
| 53 | DNS |

## Update by hand

As root on the server. This discards local edits in `/root/hostrix`; accounts, domains and files are kept.

```bash
cd /root/hostrix && git fetch origin && git reset --hard origin/main && make web build \
  && systemctl stop hostrix-api hostrix-agent \
  && install -m 755 dist/hostrix-api dist/hostrix-agent dist/hostrixctl /usr/local/hostrix/bin/ \
  && systemctl start hostrix-agent hostrix-api
```

Then press **Ctrl+F5** in the browser.

## Update from the panel

Administrators can open **Update Hostrix** and install a newer **signed release** with one click.
Pushing code to GitHub, or creating a release by hand on the website, does **not** show an update.

1. Once, on the publisher's Windows PC (needs Docker Desktop, OpenSSH and GitHub CLI):
   `powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Init`
2. Commit and push `internal/selfupdate/release_signers`, then update the server by hand once so it knows the key.
3. For every new version:
   `powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Version 1.0.1 -Notes "What changed"`
4. In the panel: **Update Hostrix** → enter your password → **Update**.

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
