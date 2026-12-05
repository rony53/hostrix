<p align="center">
  <img src="docs/images/banner.png" alt="RonBD: websites, Node.js apps and e-mail on your own Linux server" width="100%">
</p>

<h1 align="center">RonBD</h1>

<p align="center"><b>A free, open-source web hosting control panel for Linux, in the class of cPanel/WHM and DirectAdmin.<br>
PHP sites, Node.js apps, Git deploy, databases, DNS, SSL, e-mail, FTP/SSH, backups and customer logins.</b></p>

<p align="center">Put a website online on your own server, give it a domain and a padlock, host the mailboxes for it,<br>
and hand a customer their own login, all from one web page.</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#requirements">Requirements</a> ·
  <a href="#install">Install</a> ·
  <a href="#e-mail">E-mail</a> ·
  <a href="#server-protection">Protection</a> ·
  <a href="#upgrade-to-the-latest-version">Upgrade</a> ·
  <a href="#docs">Docs</a> ·
  <a href="#author">Author</a> ·
  <a href="#license">License</a>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue" alt="License: AGPL-3.0"></a>
  <a href="https://github.com/rony53/ronbd/releases/latest"><img src="https://img.shields.io/github/v/release/rony53/ronbd" alt="Latest release"></a>
  <a href="https://github.com/rony53/ronbd/actions/workflows/ci.yml"><img src="https://github.com/rony53/ronbd/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <img src="https://img.shields.io/badge/Ubuntu-24.04-E95420" alt="Ubuntu 24.04">
</p>

Go API + root agent + React UI, SQLite panel database.

> **Work in progress, not production ready.** Use it on a test server.
> On a real test system the web hosting, MariaDB, phpMyAdmin and most DNS checks have passed. Disabling DNSSEC, FTP, SSH/SFTP,
> suspension of those logins, Phase 4 account cleanup and the panel updater have not been verified end to end.

## Features

| Area | What works today |
|---|---|
| 👥 **Accounts** | administrators, resellers and customers, hosting packages with limits, two-factor login |
| 🌐 **Websites** | primary, addon, subdomain and alias domains, Nginx, per-account PHP-FPM, redirects, error pages, hotlink and password protection |
| 🔒 **SSL** | self-signed, custom, Let's Encrypt with auto-renewal, wildcard certificates (with RonBD DNS) |
| 📁 **Files** | web file manager with editor, archives and trash |
| 🗄️ **Databases** | MariaDB databases and users, import/export, phpMyAdmin single sign-on (see Known issues) |
| 🧭 **DNS** | PowerDNS zones and records, DNSSEC, secondary servers |
| 🔑 **Access** | FTP over TLS, SFTP and an optional jailed shell with SSH keys |
| 🟩 **Node.js apps** | run as sandboxed services with their own port, npm install, environment variables, logs, connected to a domain |
| 🚀 **Git deploy** | pull a branch into a site over SSH (generated deploy key) or HTTPS; deploy on push with a GitHub, Gitea or GitLab webhook; Node.js apps in that folder are reinstalled and restarted |
| 💾 **Backups** | websites and databases, on demand or daily/weekly, download and restore (stored on the server, in the account's home) |
| ⏰ **Scheduled jobs** | cron-style schedules, run as sandboxed systemd timers under the account's resource limits |
| 🖥️ **Panel** | tiled dashboards for administrators and customers, update from signed GitHub releases |
| ✉️ **E-mail** (new, untested on a real server) | mailboxes on your domains over IMAP, POP3 and SMTP, with DKIM, SPF and DMARC records, forwarders, autoresponders, vacation messages, spam filters, mailing lists, MX records, and Roundcube webmail with one-click sign-in from the panel; install with `--mail` |
| 🛡️ **Server protection** (new, tested in a container only) | nftables firewall, IP block and unblock, Fail2ban, CrowdSec and the ModSecurity web firewall, all from the administrator dashboard; see [Server protection](#server-protection) |
| 🔌 **API and MCP** (new) | API tokens, one-time customer login links for billing systems, disk and bandwidth use per account, and an MCP server so a user's AI assistant can manage the hosting; the API documentation is built into the panel; see [API and MCP](docs/api.md) |

Not built yet: catch-all addresses, the mail queue screen, malware (web-shell) scanning and security alerts.

Each website lives in:

```
/home/<username>/domains/<domain>/public_html
```

A new primary, addon or subdomain starts with a preview page (`index.html`) in that folder. Upload your own files to replace it.

## Screenshots

Taken from a throw-away demo panel with made-up data. Click a picture to see it full size.

### Sign in and dashboards

<table>
<tr>
<td width="50%" valign="top" align="center"><a href="docs/images/sign-in.png"><img src="docs/images/sign-in.png" alt="Sign in"></a><br><sub><b>Sign in</b></sub></td>
<td width="50%" valign="top" align="center"><a href="docs/images/admin-dashboard.png"><img src="docs/images/admin-dashboard.png" alt="Administrator dashboard"></a><br><sub><b>Administrator dashboard</b></sub></td>
</tr>
<tr>
<td width="50%" valign="top" align="center"><a href="docs/images/customer-dashboard.png"><img src="docs/images/customer-dashboard.png" alt="Customer dashboard"></a><br><sub><b>Customer dashboard</b></sub></td>
<td width="50%" valign="top" align="center"><a href="docs/images/security.png"><img src="docs/images/security.png" alt="Password and two-factor"></a><br><sub><b>Password and two-factor</b></sub></td>
</tr>
</table>

### Websites

<table>
<tr>
<td width="50%" valign="top" align="center"><a href="docs/images/domains.png"><img src="docs/images/domains.png" alt="Domains"></a><br><sub><b>Domains</b></sub></td>
<td width="50%" valign="top" align="center"><a href="docs/images/file-manager.png"><img src="docs/images/file-manager.png" alt="File manager"></a><br><sub><b>File manager</b></sub></td>
</tr>
<tr>
<td width="50%" valign="top" align="center"><a href="docs/images/php-settings.png"><img src="docs/images/php-settings.png" alt="PHP settings"></a><br><sub><b>PHP settings</b></sub></td>
<td width="50%" valign="top" align="center"><a href="docs/images/node-apps.png"><img src="docs/images/node-apps.png" alt="Node.js apps"></a><br><sub><b>Node.js apps</b></sub></td>
</tr>
<tr>
<td width="50%" valign="top" align="center"><a href="docs/images/git-deploy.png"><img src="docs/images/git-deploy.png" alt="Git deploy"></a><br><sub><b>Git deploy</b></sub></td>
<td width="50%" valign="top" align="center"><a href="docs/images/cron-jobs.png"><img src="docs/images/cron-jobs.png" alt="Cron jobs"></a><br><sub><b>Cron jobs</b></sub></td>
</tr>
</table>

### Databases, DNS, e-mail and access

<table>
<tr>
<td width="50%" valign="top" align="center"><a href="docs/images/databases.png"><img src="docs/images/databases.png" alt="Databases"></a><br><sub><b>Databases</b></sub></td>
<td width="50%" valign="top" align="center"><a href="docs/images/dns.png"><img src="docs/images/dns.png" alt="DNS records"></a><br><sub><b>DNS records</b></sub></td>
</tr>
<tr>
<td width="50%" valign="top" align="center"><a href="docs/images/email.png"><img src="docs/images/email.png" alt="E-mail accounts"></a><br><sub><b>E-mail accounts</b></sub></td>
<td width="50%" valign="top" align="center"><a href="docs/images/ftp-ssh.png"><img src="docs/images/ftp-ssh.png" alt="FTP and SSH"></a><br><sub><b>FTP and SSH</b></sub></td>
</tr>
<tr>
<td width="50%" valign="top" align="center"><a href="docs/images/backups.png"><img src="docs/images/backups.png" alt="Backups"></a><br><sub><b>Backups</b></sub></td>
</tr>
</table>

### Server administration

<table>
<tr>
<td width="50%" valign="top" align="center"><a href="docs/images/admin-accounts.png"><img src="docs/images/admin-accounts.png" alt="Accounts"></a><br><sub><b>Accounts</b></sub></td>
<td width="50%" valign="top" align="center"><a href="docs/images/admin-packages.png"><img src="docs/images/admin-packages.png" alt="Hosting packages"></a><br><sub><b>Hosting packages</b></sub></td>
</tr>
<tr>
<td width="50%" valign="top" align="center"><a href="docs/images/admin-server-status.png"><img src="docs/images/admin-server-status.png" alt="Server status and services"></a><br><sub><b>Server status and services</b></sub></td>
<td width="50%" valign="top" align="center"><a href="docs/images/admin-php-versions.png"><img src="docs/images/admin-php-versions.png" alt="PHP versions"></a><br><sub><b>PHP versions</b></sub></td>
</tr>
<tr>
<td width="50%" valign="top" align="center"><a href="docs/images/admin-server-names.png"><img src="docs/images/admin-server-names.png" alt="Server name and nameservers"></a><br><sub><b>Server name and nameservers</b></sub></td>
</tr>
</table>

## Requirements

- Ubuntu 24.04, x86_64, **fresh install** (RonBD reconfigures Nginx, PHP, MariaDB, DNS, FTP and SSH)
- Root access, 2 GB RAM recommended (1 GB minimum, with swap for building)
- Take a snapshot first: there is no uninstaller yet

Debian 13 and AlmaLinux/Rocky 9 are design targets but untested.

## Install

> **RonBD was called Hostrix.** These steps are for a fresh server. Do not run them on a server that already runs
> Hostrix: see [Servers running Hostrix](#servers-running-hostrix).

Run on the server as root (`sudo -i`):

```bash
apt update && apt install -y git make
snap install go --classic
snap install node --classic --channel=22
git clone https://github.com/rony53/ronbd.git /root/ronbd
cd /root/ronbd
make web build
./dist/ronbd-agent install --bin-dir ./dist
```

<details>
<summary><b>No snap? Install Go and Node.js from packages</b></summary>

If snap is not available, or the shell says `go: not found`, you can install Go from Ubuntu's packages instead of
`snap install go --classic`:

```bash
apt update && apt install -y golang-go
go env -w GOTOOLCHAIN=auto
```

Ubuntu's Go is older than RonBD needs; the second line lets it download the required version on the first build.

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

</details>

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

If Let's Encrypt refuses any name, nothing changes and the reason is shown. After the first certificate the panel renews it by itself. Then open the panel as `https://server.example.com:2087`. For `ronbdctl` with an API token, set `RONBD_URL` to that address and drop `--ca-file`.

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
./dist/ronbd-agent install --bin-dir ./dist --force --mail
```

(On a new server leave out `--force`. On an installed server, update the code first with the [upgrade command](#upgrade-to-the-latest-version): `--force` with a `ronbd-agent` from version 1.1.38 or earlier [replaces the secret keys](docs/recover-keys.md).) Then, in the panel, open **E-mail Accounts**, turn e-mail on for a domain and create mailboxes.

Before you rely on it:

- Your provider must allow **port 25**, both incoming and outgoing. Many VPS providers block it until you ask.
- Set **reverse DNS (PTR)** for the server's IP to the server's hostname, at your provider.
- Use a server with at least 2 GB RAM.
- The mail ports must be open. The [RonBD firewall](#server-protection) opens them unless you close **E-mail**; with ufw: `ufw allow 25,465,587,993,995,143,110/tcp`
- The mail certificate is self-signed (`/etc/ronbd/mail/`), so mail programs warn once.
- Websites send mail by signing in to a mailbox over SMTP (port 587). PHP `mail()` and local `sendmail` are refused for hosting accounts.
- Each mailbox may send 200 messages per hour. The per-package sending limit is not applied yet.
- RonBD backups do not include mailboxes yet.
- An upgrade without `--mail` leaves an existing mail setup as it is. A mail server set up by an earlier version needs one [update](#forwarders-replies-spam-and-lists) for the features below.
- Versions before webmail was added set up Rspamd so that all mail was refused with "try again later". Installing webmail, or running the upgrade command with `--mail`, corrects it.

### Forwarders, replies, spam and lists

The **E-mail** section of the dashboard has these for every domain with e-mail on. Administrators and resellers choose the customer on each page.

| Page | What it does |
|---|---|
| **Forwarders** | sends mail for an address on to other addresses, with or without keeping a copy in the mailbox |
| **Autoresponders** | answers whoever writes to a mailbox or forwarder; one reply per sender in 1 to 30 days |
| **Vacation Messages** | the same between two dates (UTC); it replaces the autoresponder while it runs |
| **SPAM Filters** | per domain: move spam to Junk or delete it, choose the score that counts as spam, and list senders who are never or always spam |
| **Mailing Lists** | one address that delivers to all members; by default only people signed in to this mail server may write to it |
| **MX Records** | which server receives the domain's mail, when DNS is hosted here |

- **A mail server set up by an earlier version** needs a one-time update: sign in as administrator, open **E-mail Accounts** and press **Update mail server**. It installs `dovecot-sieve`, adds a few settings and restarts the mail services for a moment. If a step fails, the settings are put back.
- Automatic replies never answer mailing lists, other automatic mail, spam, or mail that does not name the address in To or Cc.
- Forwarded mail from outside can fail the sender's SPF check at the receiving provider, because it arrives from your server.
- A deleted spam message cannot be recovered. Start with **Junk**.
- Mailing lists are plain distribution lists: no subscribe or unsubscribe links, no archive.

### Webmail

Roundcube (Ubuntu's package) comes with the mail server: with `--mail`, or after **Install mail server** in the panel. On a server that already has mail, an administrator presses **Install webmail** on the E-mail page.

- Address: `https://SERVER_IP:2095`. The port must be open (with ufw: `ufw allow 2095/tcp`). It uses the panel's self-signed certificate.
- Mailbox users sign in with the full address and the mailbox password.
- The account that owns a mailbox can also press **Open webmail** beside it. RonBD then makes a temporary password for that one mailbox, accepted only from the server itself, for at most 8 hours. Administrators and resellers cannot open a customer's mail this way.
- Roundcube comes from Ubuntu's `universe` repository. It is updated with the server's other packages when Ubuntu publishes a fix, but Ubuntu does not promise security fixes for `universe` packages without Ubuntu Pro.
- A Roundcube that you set up yourself on this server is left alone; RonBD then does not add its webmail.
- Not included yet: filter rules inside webmail, changing the password inside webmail, removing webmail.

## Sign in

| Who | Address |
|---|---|
| Administrators and resellers | `https://SERVER_IP:2087` |
| Customers | `https://SERVER_IP:2083` |

The browser warns about the self-signed certificate. After signing in, change the password and turn on 2FA.

First steps: **Hosting Packages** (create a package) → **Accounts** (create a customer) → **Domains** (add a site) → **File Manager** (upload to `public_html`).

## Server protection

Administrators open **Server Manager → Server Protection**. New installs have `nftables`; nothing is filtered or installed until you switch it on.

| Protection | What it does | What you can do on the page |
|---|---|---|
| **Firewall** (nftables) | only the open ports can be reached | switch on and off, close a standard service, open or close extra ports, limit a rule to one address or network |
| **Blocked addresses** | drops everything from an IP address or network | block for 1 hour, 1 day, 1 week or until removed; **Unblock everywhere** also clears Fail2ban and CrowdSec |
| **Fail2ban** | blocks addresses that keep guessing passwords on SSH, FTP, mail and the panel | install, switch on and off, set the limits (default: 5 failures in 10 minutes blocks for 1 hour), trusted addresses, see and lift bans |
| **CrowdSec** | blocks addresses with a bad reputation and website scanners | install, switch on and off, see and lift this server's own blocks |
| **ModSecurity** | checks web requests against the OWASP Core Rule Set | install, choose off / watch only / block, switch a rule off, read recent findings; switch it off for single websites (see below) |

**The firewall cannot be switched on by mistake for good.** New rules run for 90 seconds and are undone unless you press **Keep these rules**. SSH (the ports `sshd` really uses) and the administrator panel stay open to everyone you have not blocked. Only kept rules are loaded after a reboot. The page refuses to switch the firewall on while ufw is active (`ufw disable` first). If you are ever locked out, use your provider's console:

```bash
systemctl disable --now ronbd-firewall; nft delete table inet ronbd
```

**Before you install a guard:**

- Installing from the page needs your password and works on Ubuntu 24.04 only. The packages come from Ubuntu's repositories.
- **CrowdSec shares data:** the addresses that attack your server are sent to crowdsec.net, and the server receives its list of known bad addresses. You have to agree on the page. Ubuntu ships an older CrowdSec (1.4).
- **ModSecurity starts in watch only.** Leave it a few days, switch off rules that catch normal visits, then choose **Block attacks**. phpMyAdmin and webmail are not checked.
- **Each website can be switched off** on the **ModSecurity** page: customers for their own domains, administrators and resellers for the accounts they manage. Aliases follow their domain. Websites are on until someone switches them off. The old "Websites not checked" list is gone because a visitor could abuse it to skip the check on other websites; after updating, websites that were on that list are checked again, so switch them off on the ModSecurity page if they need it.
- Fail2ban never blocks the server's own addresses. If you installed the mail server after Fail2ban, press **Save settings** once to add the mail jails.

**Ports.** The firewall knows these services. If you use ufw instead, open them yourself (allow your SSH port first):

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
| 25, 465, 587, 993, 995, 143, 110 | e-mail |

## Upgrade to the latest version

### Servers running Hostrix

**A Hostrix server cannot be upgraded to RonBD.** The programs, services, system user, folders (`/etc/ronbd`,
`/var/lib/ronbd`, `/usr/local/ronbd`) and API token prefix (`rb_`) all have new names, and there is no migration
script yet. Installing RonBD over Hostrix would set up a second panel with new keys on the same server.

- Do not run the install or upgrade commands on that server, including an old `git reset --hard origin/main` command
  in `/root/hostrix`: the repository now contains RonBD.
- To move to RonBD, install it on a fresh server and create the accounts again, then copy over website files,
  databases and mail.

### RonBD servers

Anyone with root access to a server that already runs RonBD can upgrade it from GitHub.

**1.** Log in to the server and become root:

```bash
sudo -i
```

**2.** Run this one command. It takes a few minutes and stops at the first error; if the build fails, the running panel is not touched.

```bash
cd /root/ronbd && git fetch origin && git reset --hard origin/main && make web build && systemctl stop ronbd-api ronbd-agent && ./dist/ronbd-agent install --bin-dir ./dist --force
```

If it says `go: not found`, this shell does not have Go on its search path: run `export PATH=$PATH:/snap/bin:/usr/local/go/bin` and try again. If Go is not installed at all, run `apt update && apt install -y golang-go && go env -w GOTOOLCHAIN=auto`. If the installer itself fails, the panel has already been stopped: bring the previous version back with `systemctl start ronbd-agent ronbd-api`.

**3.** Check that everything is running (each line should say `active`):

```bash
systemctl is-active ronbd-agent ronbd-api nginx mariadb pdns pure-ftpd ssh
```

**4.** Press **Ctrl+F5** in the browser.

| Kept | Replaced or lost |
|---|---|
| accounts, passwords, domains, databases, website files, saved DNS settings | local edits in `/root/ronbd` |
| the secret keys `/etc/ronbd/master.key` and `agent.key`, so two-factor logins, mail signing keys and other encrypted data stay readable | manual changes to the nginx, PHP, MariaDB, PowerDNS, Pure-FTPd, SSH and mail files that RonBD manages |
| `/etc/ronbd/ronbd.toml`, including your own changes | the RonBD service files |
| the panel and FTP certificates (a self-signed one is renewed when it has under 30 days left or does not cover a new `--hostname`) | internal passwords between RonBD and PowerDNS or phpMyAdmin (renewed, nothing to do) |

To get a new self-signed panel certificate, delete `/etc/ronbd/tls/panel.crt` and `panel.key` before running the command.

**Server protection on an existing server:** it arrives with this command or with a panel update. A panel update does not add packages; if the page says nftables is missing, run `apt-get install nftables`.

If `/root/ronbd` does not exist (the server was installed from copied programs), download it first, then run the command in step 2:

```bash
apt update && apt install -y git make && snap install go --classic && snap install node --classic --channel=22 && git clone https://github.com/rony53/ronbd.git /root/ronbd
```

Take a server snapshot before upgrading if the panel hosts anything you care about: an upgrade is not rolled back automatically.

## Update from the panel

Administrators can open **Update RonBD** and install a newer **signed release** with one click.
No release has been published under the RonBD name yet (the older ones are Hostrix builds), so until the first one
is, use the [upgrade command](#upgrade-to-the-latest-version).
Creating a release by hand on the website does **not** show an update.

**Automatic releases:** run `powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -InitCI` once, commit and
push `internal/selfupdate/release_signers`, and upgrade each server once. From then on every push to `main` that
passes the tests is published as a new version, and administrators see it on their dashboard.
Read the security trade-off in [docs/updates.md](docs/updates.md).

<details>
<summary><b>Publishing releases from your own PC</b></summary>

**Releases from your PC** (without `-InitCI`, pushing code alone shows no update):

1. Once, on the publisher's Windows PC (needs OpenSSH, GitHub CLI, and Docker Desktop or a Linux build server):
   `powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Init`
2. Commit and push `internal/selfupdate/release_signers`, then update the server by hand once so it knows the key.
3. For every new version:
   `powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Version 1.0.1 -Notes "What changed"`
   Without Docker, add `-BuildServer user@host`: the release is built and tested on that Linux server
   over SSH (no root needed; it needs git, make, Go and Node.js) and signed on your PC.
4. In the panel of each server: **Update RonBD** → enter your password → **Update**.

Details, rollback and limits: [docs/updates.md](docs/updates.md).

If you run your own fork, create your own key: whoever holds the signing key can run code as root on servers that trust it.

</details>

## Troubleshooting

```bash
/usr/local/ronbd/bin/ronbdctl local doctor
systemctl is-active ronbd-agent ronbd-api nginx mariadb pdns pure-ftpd ssh
journalctl -u ronbd-agent -u ronbd-api -n 50 --no-pager
/usr/local/ronbd/bin/ronbdctl local reset-admin --disable-2fa   # new admin password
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
- Panel updates replace only the three RonBD programs, not system service configuration.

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
| [API and MCP](docs/api.md) | tokens, login links, usage, connecting an AI assistant |
| [API design](docs/api-design.md) | |
| [Security model](docs/security-model.md) | risks and mitigations |

## Author

<table>
<tr>
<td align="center" width="170"><a href="https://github.com/rony53"><img src="https://github.com/rony53.png?size=140" width="120" alt="Mahbub Hasan"></a></td>
<td>

**Mahbub Hasan** ([@rony53](https://github.com/rony53))<br>
Ronbd · Bangladesh

🌐 [www.ronbd.com](http://www.ronbd.com)<br>
✉️ [rony_ahmedd@yahoo.com](mailto:rony_ahmedd@yahoo.com)<br>
📞 [01717545153](tel:+8801717545153)

</td>
</tr>
</table>

Found a bug or want a feature? [Open an issue](https://github.com/rony53/ronbd/issues).

## License

[AGPL-3.0](LICENSE)
