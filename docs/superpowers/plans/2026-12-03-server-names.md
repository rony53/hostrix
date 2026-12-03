# Server Names Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Admin screen for the server host name, ns1 and ns2.

**Architecture:** A root agent action changes the Linux host name. A new API endpoint saves the names, writes panel-managed address records and re-publishes all zones. A new React page calls it.

**Tech Stack:** Go, SQLite, React/TypeScript.

**Spec:** docs/superpowers/specs/2026-12-03-server-names-design.md

## Global Constraints
- Administrators only, cookie sessions only, refused while impersonating.
- No new dependencies.
- Processes start only through `internal/agent/execx`.

## Review Focus
- A user record (A, AAAA or CNAME) already on a nameserver label: kept, no broken zone, a warning.
- Host name unchanged and short (`ubuntu`): saving only nameservers still works.
- Agent fails to change the host name: nothing is saved.
- Renaming ns1: the old panel-managed record disappears.
- ns1 domain added after saving: its new zone gets the records.

### Task 1: Agent host name actions
**Files:** Create `internal/proto/hostname.go`, `internal/agent/actions/hostname.go`, `hostname_test.go`; modify `internal/dnsspec/dnsspec.go`, `internal/agent/actions/actions.go`, `internal/agent/execx/execx.go`.
**Produces:** `proto.ActHostnameGet="server.hostname.get"`, `proto.ActHostnameSet="server.hostname.set"`, `proto.Hostname{Name string "name"}`, `dnsspec.ServerName(s) (string, error)` (lower case, no trailing dot).
- [ ] Failing tests: set runs `hostnamectl set-hostname server.example.com`; `/etc/hosts` gets `127.0.1.1\tserver.example.com server`, other lines kept; cloud-init file written only if `/etc/cloud/cloud.cfg.d` exists; bad names (`ubuntu`, `a b.com`, `1.2.3.4`, `x_y.com`, 65+ chars) run nothing; failing hostnamectl leaves `/etc/hosts` untouched; get returns `/etc/hostname`.
- [ ] Implement, run `go test ./internal/agent/... ./internal/dnsspec/`, commit.

### Task 2: API
**Files:** Create `internal/api/servernames.go`, `servernames_test.go`; modify `router.go`, `dns.go` (resyncZones, createZoneFor), `ssl.go` (settingsPut republishes on dns.ns1/ns2/ip/ip6 change).
**Produces:** `GET/PUT /api/v1/server/names`, body `{hostname,ns1,ns2}`, reply `{hostname,ns1,ns2,ip,ip6,dns_enabled,warnings}`.
- [ ] Failing tests for refusals, validation, saving, records, zone re-publish, and each Review Focus line.
- [ ] Implement, `go test ./...`, `go vet ./...`, commit.

### Task 3: Web page and documents
**Files:** Create `web/src/pages/ServerNames.tsx`; modify `App.tsx`, `nav.ts`, `api4.ts`, `README.md`, `docs/api-design.md`, `docs/install-guide.md`.
- [ ] Page with three fields, Save, confirmation before a host name change, warnings list, registrar help text.
- [ ] `npm run build`, check in the browser, commit.
