# Hostrix — Project folder structure

Monorepo, single Go module `github.com/<org>/hostrix`. Go ≥ 1.24 (for `os.Root` path-jail primitives).

```
hostrix/
├── cmd/
│   ├── hostrix-api/main.go        # unprivileged API + embedded UI
│   ├── hostrix-agent/main.go      # root agent (also `install`, and `helper` re-exec mode)
│   └── hostrixctl/main.go         # CLI (REST client + `local` recovery cmds)
│
├── internal/
│   ├── api/                       # HTTP layer (chi router)
│   │   ├── server.go              # listeners 2087/2083, TLS, graceful shutdown
│   │   ├── middleware/            # auth, csrf, ratelimit, secure headers, request id, audit
│   │   ├── accounts/ packages/ resellers/ domains/ ssl/ dns/ databases/
│   │   ├── files/ ftp/ mail/ apps/ backups/ security/ server/ cron/ webhooks/
│   │   └── gen/                   # oapi-codegen output (generated, committed)
│   ├── agent/
│   │   ├── server/                # socket listener, SO_PEERCRED, envelope verify, replay cache
│   │   ├── registry/              # action registry (the whitelist)
│   │   ├── actions/               # one package per module (account, domain, php, cert, dns, db,
│   │   │                          #   mail, ftp, app, backup, fw, service, pkg, sys, panel)
│   │   ├── txn/                   # plan/apply/verify/rollback engine, locks, journal
│   │   ├── execx/                 # the ONLY place os/exec is allowed
│   │   ├── render/                # template engine (text/template, strict, golden-tested)
│   │   ├── platform/              # distro abstraction (ubuntu, debian, rhel)
│   │   ├── helper/                # re-exec as tenant uid: fs ops, archives, git, npm, composer
│   │   ├── reconcile/             # rebuild generated config + projections from panel.db
│   │   └── install/               # fresh-server installer logic
│   ├── proto/                     # shared action arg/result structs + envelope (API & agent import)
│   ├── auth/                      # argon2id, sessions, totp, api tokens, rbac policy
│   ├── store/                     # SQLite access (sqlc-generated queries), tx helpers, writer queue
│   ├── audit/                     # audit log writer (audit.db)
│   ├── jobs/                      # async job runner + SSE hub
│   ├── scheduler/                 # renewals, backups, usage collection, cleanup
│   ├── acme/                      # lego wrapper (HTTP-01, DNS-01)
│   ├── crypto/                    # AES-256-GCM envelope for secrets-at-rest, key loading
│   ├── validate/                  # shared grammars: username, domain, path, email, ini value…
│   ├── config/                    # /etc/hostrix/hostrix.toml loading
│   └── i18n/                      # server-side message catalogs
│
├── db/
│   ├── migrations/                # goose SQL: 0001_init.sql …  (panel.db)
│   ├── audit_migrations/          # audit.db schema
│   └── queries/                   # sqlc .sql query files
│
├── web/                           # React + Vite + TS + Tailwind
│   ├── src/{app,components,features/<module>,hooks,i18n,lib/api}
│   └── ...                        # built to web/dist, embedded via go:embed
│
├── templates/                     # config templates rendered by the agent (embedded)
│   ├── nginx/{vhost.conf.tmpl, ssl.conf.tmpl, proxy.conf.tmpl, snippets/}
│   ├── php-fpm/pool.conf.tmpl
│   ├── systemd/{app.service.tmpl, php-dedicated@.service.tmpl, slice.conf.tmpl}
│   ├── postfix/ dovecot/ rspamd/ opendkim/ pdns/ pureftpd/ nftables/ fail2ban/ sshd/
│   └── golden/                    # expected renders for tests
│
├── installer/
│   ├── install.sh                 # tiny bootstrap: detect OS, download, verify, exec agent install
│   └── uninstall.sh
│
├── deploy/
│   ├── systemd/{hostrix-api.service, hostrix-agent.service}
│   └── packaging/                 # deb/rpm metadata (later)
│
├── openapi/openapi.yaml           # source of truth for REST API
├── test/
│   ├── docker/{ubuntu24,debian13,alma9}/Dockerfile   # systemd-enabled test images
│   ├── vagrant/Vagrantfile
│   ├── integration/               # runs actions for real in the containers
│   └── e2e/                       # Playwright UI tests
│
├── docs/                          # architecture, security-model, install guide, user guides
├── .github/workflows/             # ci.yml, release.yml, codeql.yml
├── Makefile  go.mod  LICENSE (AGPL-3.0)  README.md  SECURITY.md  CONTRIBUTING.md
```

## Runtime layout on a server

```
/usr/local/hostrix/bin/            hostrix-api hostrix-agent hostrixctl
/etc/hostrix/                      hostrix.toml  agent.key (0440 root:hostrix)  master.key (0400 hostrix)
/var/lib/hostrix/                  panel.db audit.db  projections/{mail.db,pdns.db}  staging/ rollback/ journal/
/var/log/hostrix/                  api.log agent.log
/run/hostrix/agent.sock            0660 root:hostrix
/etc/nginx/conf.d/hostrix/         generated vhosts (one file per domain)
/home/<account>/                   domains/<domain>/public_html/ mail/ logs/ tmp/ .ssh/ apps/ backups-local/
```

## Enforced conventions
- `os/exec` imported only by `internal/agent/execx` (golangci-lint `depguard`).
- `internal/api` must not import `internal/agent/*`; they share only `internal/proto`.
- SQL only through sqlc-generated, parameterized queries (no string-built SQL; lint rule).
- Every action has: validator unit tests, golden render tests, and an integration test with an idempotency re-run and a forced-failure rollback case.
