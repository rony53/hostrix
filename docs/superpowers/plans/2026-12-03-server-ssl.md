# Server SSL Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Let's Encrypt certificate for the server host name and mail name, from the admin panel.

**Architecture:** API issues (existing ACME issuer) and renews; a new root agent action installs; the API reloads its own certificate from disk.

**Tech Stack:** Go, React/TypeScript.

**Spec:** docs/superpowers/specs/2026-12-03-server-ssl-design.md

## Global Constraints
- Administrators only, cookie sessions only, refused while impersonating. No new dependencies.

## Review Focus
- A reload that fails: old files back with the old owner, services reloaded again.
- No mail server or no FTP: their files are not created.
- A stopped service is not started by a certificate change.
- Half-written certificate/key pair: the panel keeps serving the old one.
- Mail server installed after the certificate: the next renewal adds it.

### Task 1: Agent
`internal/proto/servercert.go`: `ActServerCertInfo="server.cert.info"` -> `ServerCertInfo{MailHost "mail_host"}`; `ActServerCertInstall="server.cert.install"` with `ServerCertArgs{CertPEM,KeyPEM}`.
`internal/agent/actions/servercert.go` (+ test); `Paths.PanelCert, PanelKey, FTPCert, MailTLSDir`, set from config in `cmd/hostrix-agent`.

### Task 2: API
`internal/api/servercert.go` (+ test): `GET/POST /api/v1/server/certificate`, `renewServerCert` called from `RenewDue`;
`internal/api/certreload.go` (+ test): `certReloader(certFile, keyFile)` for `tls.Config.GetCertificate`.

### Task 3: Web and documents
`web/src/components/ServerCert.tsx` on the ServerNames page; README, docs/api-design.md.
