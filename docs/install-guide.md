# RonBD — Install guide (Phase 2)

## Requirements
- Fresh VPS, Ubuntu 24.04+ / Debian 13+ / AlmaLinux or Rocky 9+, systemd, root access, 1 GB RAM minimum.
- Ports 2087 (admin/reseller) and 2083 (user) reachable. Port 22 stays your SSH.
- For **disk quotas** the filesystem hosting `/home` needs user quota enabled (`usrquota` mount option). Without it
  RonBD still works but reports a warning and does not enforce disk limits (limits for CPU/RAM/processes are enforced via cgroups).

## Install
There is no one-line (`curl | bash`) installer yet: `installer/install.sh` is unfinished, so build from the source.
Run on a fresh Ubuntu 24.04 server as root (`sudo -i`):
```bash
apt update && apt install -y git make
snap install go --classic
snap install node --classic --channel=22
git clone https://github.com/rony53/ronbd.git /root/ronbd
cd /root/ronbd
make web build
./dist/ronbd-agent install --bin-dir ./dist
# optional: --hostname panel.example.com   (name placed in the self-signed certificate)
```
A server that runs Hostrix, the earlier name of RonBD, cannot be upgraded: see
[Servers running Hostrix](../README.md#servers-running-hostrix).

### Preview without changing anything
```bash
sudo ./ronbd-agent install --bin-dir ./dist --dry-run
```

## What the installer does
1. Checks OS version and root; refuses if `/etc/ronbd/ronbd.toml` exists (use `--force` to reinstall).
2. Installs `acl`, `quota`, `ca-certificates`.
3. Creates the `ronbd` system user/group and directories (`/etc/ronbd`, `/var/lib/ronbd`, `/var/log/ronbd`, `/usr/local/ronbd/bin`).
4. Installs binaries, generates `agent.key` (0440 root:ronbd) and `master.key` (0400 ronbd). **Existing keys are never overwritten, not even with `--force`** (that would make encrypted data unreadable). A reinstall also keeps an existing `ronbd.toml` and usable certificates; delete a file first if you want a new one. If keys were replaced, see [recover-keys.md](recover-keys.md).
5. Generates a self-signed ECDSA certificate for the panel ports.
6. Writes `/etc/ronbd/ronbd.toml`, creates and migrates `panel.db` and `audit.db`, creates the `admin` account with a random 20-character password (**printed once**).
7. Installs and starts `ronbd-agent.service` (root, sandboxed) and `ronbd-api.service` (unprivileged, sandboxed).

At the end it prints the URLs and the admin password. Sign in, **enable 2FA**, and change the password.

## Data services (Phase 4)
The installer also sets up MariaDB (hardened, local-only), phpMyAdmin (own port **2096**, single sign-on only), PowerDNS (authoritative, API on loopback), Pure-FTPd (TLS required, passive ports 30000-30100) and an sshd drop-in (SFTP chroot, key-only). Open in your firewall: **53/tcp+udp** (DNS), **21** and **30000-30100** (FTP), **22** (SSH/SFTP), **2096** (phpMyAdmin); 3306 only if you enable remote MariaDB. DNS hosting is enabled on first install with the server's IPv4 address and placeholder nameservers (`--no-dns` skips this); change them under Server Manager → Server Name & Nameservers. Settings an administrator already saved are never overwritten. For public domains, the glue records for those nameservers must exist at your registrar. Packages are installed with services held back (policy-rc.d) and started only after configuration.

## After install
```bash
ronbdctl local doctor              # permissions, DB, certificate expiry, agent socket, listeners
ronbdctl local reset-admin         # break-glass: new random admin password, revokes sessions (--disable-2fa to clear 2FA)
journalctl -u ronbd-agent -u ronbd-api -f
```
Using the CLI remotely: create a token in the UI (or `POST /api/v1/auth/tokens`), then
```bash
export RONBD_URL=https://panel.example.com:2087 RONBD_TOKEN=rb_...
ronbdctl --ca-file /etc/ronbd/tls/panel.crt accounts list      # TLS verification is never disabled
```

## Uninstall (Phase 2)
`systemctl disable --now ronbd-api ronbd-agent`, remove `/usr/local/ronbd`, `/etc/ronbd`, `/var/lib/ronbd`, the two unit files,
and (if desired) tenant users (`getent passwd | awk -F: '$3>=10000 && $3<60000'`). A scripted uninstaller arrives in Phase 7.

## Troubleshooting
| Symptom | Check |
|---|---|
| Browser warns about certificate | Expected: self-signed. Phase 3 adds Let's Encrypt for the panel hostname. |
| `agent unavailable` in UI | `systemctl status ronbd-agent`; socket `/run/ronbd/agent.sock` must be `0660 root:ronbd`. |
| Account create returns a quota warning | Enable `usrquota` on the filesystem holding `/home`, `quotacheck -cum /home && quotaon /home`, then re-apply limits. |
| Locked out | `ronbdctl local reset-admin --disable-2fa` |
