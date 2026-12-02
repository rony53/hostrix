# Hostrix

Open-source web hosting control panel (cPanel/WHM/DirectAdmin class) for Ubuntu 24.04, Debian 13 and AlmaLinux/Rocky 9+.
Go API + root agent + React UI, SQLite panel DB, AGPL-3.0.

**Status: Phase 4 — everything from Phase 2 (auth, accounts, packages, agent, dashboard, installer) plus
domains (primary/addon/subdomain/alias), Nginx vhosts, per-account PHP-FPM, redirects/error pages/hotlink/password-protected directories,
SSL (self-signed, custom, Let's Encrypt with auto-renewal) and a jailed web file manager with a Monaco editor.**
Phase 4 adds MariaDB + phpMyAdmin SSO, PowerDNS (DNSSEC, wildcard DNS-01) and FTP/SFTP/SSH keys; mail comes in Phase 5.

> **Work in progress, not production ready.** Phase 4 is not fully verified: on a real system the MariaDB, phpMyAdmin and most DNS checks have passed, but disabling DNSSEC, FTP, SSH/SFTP, suspension of those logins and Phase 4 account cleanup have not. No signed release exists yet, so the one-line install does not work.

```bash
curl -sSL https://<release-host>/install.sh | sudo bash        # see docs/install-guide.md
```

## Develop
```bash
make web          # build the UI (needs Node 22+)
make test         # go test -race ./...   (Go 1.24+)
make build        # static binaries in ./dist (linux/amd64)
make integration  # real install + API flow in a systemd Ubuntu 24.04 container (needs Docker)
```

## Docs
| Doc | |
|---|---|
| [Architecture](docs/architecture.md) | components, protocol, isolation, phase map, Phase 2 deviations |
| [Install guide](docs/install-guide.md) | one-line install, what it does, recovery |
| [Test plan](docs/test-plan.md) | layers, security cases, gaps |
| [Folder structure](docs/folder-structure.md) | repo and runtime layout |
| [DB schema](docs/db-schema.md) · [migrations](db/migrations) | |
| [API design](docs/api-design.md) | |
| [Security model](docs/security-model.md) | risks R1–R18 and mitigations |
