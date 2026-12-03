# Roundcube webmail

Approved in conversation on 2026-12-03.

## Intent
Mailbox users read and send mail in the browser. They sign in with their address and password, or
the account owner opens a mailbox from the panel with one click. Mailboxes are still created and
managed on the panel's E-mail page.

## Design

### Installation
- Ubuntu 24.04 only. Packages `roundcube-core`, `roundcube-sqlite3` and the Roundcube plugins they
  need, without recommended packages (no Apache, no second database server).
- Installed together with the mail server. A server that already has mail gets an
  **Install webmail** button (administrators, admin password, progress, retry), like the mail server.
- Its own system user and PHP-FPM pool on the distribution's PHP (8.3), its own SQLite database.
- nginx on port **2095** with the panel certificate. The administrator opens the port in the firewall.
- Roundcube talks to IMAP and to the sending port on this machine only; users send only from their
  own address, as with any mail program.

### Sign-in with the mailbox password
- Roundcube's own login page.
- Repeated failed logins are limited, both in Roundcube and in nginx.

### One-click sign-in
- An **Open webmail** button beside each mailbox.
- Only the hosting account that owns the mailbox may use it. Administrators and resellers get no
  one-click access to a customer's mail.
- The root agent creates a random temporary password for that one mailbox and stores only its hash,
  with an expiry, in a separate table of the mail database. Dovecot accepts it only from this
  machine. The mailbox's own password is neither read nor changed.
- The browser sends a single-use token (valid 60 seconds) by POST to a small Roundcube plugin,
  which signs in. The token is never part of an address.
- The temporary password works for at most 8 hours, then the user opens webmail again. A mailbox has
  one at a time: opening it again ends the earlier one-click session.
- It stops working at once for a suspended or deleted mailbox or account, and when the mailbox
  password is changed.
- Every use is written to the audit log.
- No master password exists that could open all mailboxes.

## Approaches
- Sign-in: temporary per-mailbox password (chosen). A Dovecot master user was rejected: one secret
  would open every mailbox. Storing mailbox passwords in readable form was rejected.
- Source: Ubuntu's package (chosen), updated with the server's other packages. A download from the
  Roundcube project was rejected: Hostrix would have to deliver every security fix itself. The
  package is in `universe`, where fixes are not guaranteed; Ubuntu did publish one for
  CVE-2025-49113 (1.6.6+dfsg-2ubuntu0.1).

## Not included
Mail filters, auto-replies, changing the password inside Roundcube, removing webmail.

## To prove while building
- On Ubuntu 24.04, Dovecot tries the second password source and honours the this-machine-only rule,
  for both reading and sending. If it does not, stop and come back with another design.
- The panel's `form-action` security policy allows the POST to port 2095.
