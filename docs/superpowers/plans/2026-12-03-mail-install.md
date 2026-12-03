# Mail server install from the panel — plan

Spec: docs/superpowers/specs/2026-12-03-mail-install-design.md

1. Agent: `install.InstallMail`, actions `mail.status` / `mail.install`, subcommand `mail-install`,
   shared install records and lock, `rspamd` in the service list.
2. API: `GET /server/mail`, `POST /server/mail/install`, switch `mail.enabled` on when the record
   says done. UI: `MailSetup` on the E-mail and Server status pages.

## Review focus
Host name injection into debconf/config; overwriting an existing mail setup; killed install
(policy-rc.d left behind, retry); concurrent PHP install; half-configured services left running.
