# Hostrix — Install guide (Phase 2)

## Requirements
- Fresh VPS, Ubuntu 24.04+ / Debian 13+ / AlmaLinux or Rocky 9+, systemd, root access, 1 GB RAM minimum.
- Ports 2087 (admin/reseller) and 2083 (user) reachable. Port 22 stays your SSH.
- For **disk quotas** the filesystem hosting `/home` needs user quota enabled (`usrquota` mount option). Without it
  Hostrix still works but reports a warning and does not enforce disk limits (limits for CPU/RAM/processes are enforced via cgroups).

## One-line install
```bash
curl -sSL https://<release-host>/install.sh | sudo bash
# optional: --hostname panel.example.com   (name placed in the self-signed certificate)
```
The script is deliberately small (see `installer/install.sh`): it checks the OS, downloads the release tarball, **verifies its
minisign signature against a pinned key**, then runs `hostrix-agent install`. It refuses to run unverified code. Read it first if you
prefer; the manual path below does the same thing.

### Preview without changing anything
```bash
sudo ./hostrix-agent install --bin-dir ./dist --dry-run
```

### Manual install from a build
```bash
make web build                       # or download the release tarball and verify it yourself
sudo ./dist/hostrix-agent install --bin-dir ./dist
```

## What the installer does
1. Checks OS version and root; refuses if `/etc/hostrix/hostrix.toml` exists (use `--force` to reinstall).
2. Installs `acl`, `quota`, `ca-certificates`.
3. Creates the `hostrix` system user/group and directories (`/etc/hostrix`, `/var/lib/hostrix`, `/var/log/hostrix`, `/usr/local/hostrix/bin`).
4. Installs binaries, generates `agent.key` (0440 root:hostrix) and `master.key` (0400 hostrix). **Existing keys are never overwritten, not even with `--force`** (that would make encrypted data unreadable). A reinstall also keeps an existing `hostrix.toml` and usable certificates; delete a file first if you want a new one. Versions up to 1.1.38 did replace them: see [recover-keys.md](recover-keys.md).
5. Generates a self-signed ECDSA certificate for the panel ports.
6. Writes `/etc/hostrix/hostrix.toml`, creates and migrates `panel.db` and `audit.db`, creates the `admin` account with a random 20-character password (**printed once**).
7. Installs and starts `hostrix-agent.service` (root, sandboxed) and `hostrix-api.service` (unprivileged, sandboxed).

At the end it prints the URLs and the admin password. Sign in, **enable 2FA**, and change the password.

## Data services (Phase 4)
The installer also sets up MariaDB (hardened, local-only), phpMyAdmin (own port **2096**, single sign-on only), PowerDNS (authoritative, API on loopback), Pure-FTPd (TLS required, passive ports 30000-30100) and an sshd drop-in (SFTP chroot, key-only). Open in your firewall: **53/tcp+udp** (DNS), **21** and **30000-30100** (FTP), **22** (SSH/SFTP), **2096** (phpMyAdmin); 3306 only if you enable remote MariaDB. DNS hosting is enabled on first install with the server's IPv4 address and placeholder nameservers (`--no-dns` skips this); change them under Server Manager → Server Name & Nameservers. Settings an administrator already saved are never overwritten. For public domains, the glue records for those nameservers must exist at your registrar. Packages are installed with services held back (policy-rc.d) and started only after configuration.

## After install
```bash
hostrixctl local doctor              # permissions, DB, certificate expiry, agent socket, listeners
hostrixctl local reset-admin         # break-glass: new random admin password, revokes sessions (--disable-2fa to clear 2FA)
journalctl -u hostrix-agent -u hostrix-api -f
```
Using the CLI remotely: create a token in the UI (or `POST /api/v1/auth/tokens`), then
```bash
export HOSTRIX_URL=https://panel.example.com:2087 HOSTRIX_TOKEN=hx_...
hostrixctl --ca-file /etc/hostrix/tls/panel.crt accounts list      # TLS verification is never disabled
```

## Uninstall (Phase 2)
`systemctl disable --now hostrix-api hostrix-agent`, remove `/usr/local/hostrix`, `/etc/hostrix`, `/var/lib/hostrix`, the two unit files,
and (if desired) tenant users (`getent passwd | awk -F: '$3>=10000 && $3<60000'`). A scripted uninstaller arrives in Phase 7.

## Troubleshooting
| Symptom | Check |
|---|---|
| Browser warns about certificate | Expected: self-signed. Phase 3 adds Let's Encrypt for the panel hostname. |
| `agent unavailable` in UI | `systemctl status hostrix-agent`; socket `/run/hostrix/agent.sock` must be `0660 root:hostrix`. |
| Account create returns a quota warning | Enable `usrquota` on the filesystem holding `/home`, `quotacheck -cum /home && quotaon /home`, then re-apply limits. |
| Locked out | `hostrixctl local reset-admin --disable-2fa` |
