# Install the mail server from the panel

Approved in conversation on 2026-12-03. Builds on the PHP version installer.

## Intent
An administrator adds e-mail without a terminal: an **Install mail server** button on the E-mail
page and under Services on Server status, shown while no mail server is set up.

## Design
- One button installs Postfix, Dovecot, Rspamd and Redis, reusing the `install --mail` steps.
- The form asks for a mail host name (such as `mail.example.com`) and the admin password.
- Runs in its own systemd unit; shows progress, the failure reason, and allows retry.
- Admins only. Ubuntu 24.04 only. No uninstall.

## Calls made while building
- The host name needs at least three labels and must not be a hosted domain: Postfix cannot
  deliver mailboxes for its own host name.
- A Postfix that Hostrix did not set up is never overwritten.
- A failed setup leaves postfix, dovecot and rspamd stopped and disabled.
- Mail and PHP installations wait for each other.
- Progress is kept in `/var/lib/hostrix-mail-setup` (root only).

## Approaches
Reusing the installer steps in a separate unit (chosen). Showing a command to copy was rejected:
it is not an install button.

## Not done by the button
Port 25 at the provider, reverse DNS, an A record for the host name, firewall ports.

## Added after review
- The install is refused if Postfix, Dovecot, Redis or another mail program is already in use.
- Mail units are held back with a systemd condition instead of a server-wide `policy-rc.d`.
- apt runs with `--no-remove`.
