# Let's Encrypt certificate for the server host name

## Intent
An administrator gets and renews a Let's Encrypt certificate for the server itself from the panel.

## Approaches
1. Panel, phpMyAdmin, webmail and FTP only.
2. **Chosen by the user:** the same, plus mail: one certificate that also names the mail server.
3. A separate certificate per service. Rejected: more to renew, more that can differ.

## Decisions
- A box on Server Manager → Server Name & Nameservers. Administrators only, signed in, not impersonating.
- Names: the system host name, and the mail server's own name when a mail server is installed.
- HTTP-01 through the existing port 80 default site. If any name fails, nothing changes and the reason is shown.
- The unprivileged API gets the certificate. The root agent installs it: it accepts only a valid pair that
  covers the system host name, writes the panel, FTP and mail files, reloads running services and rolls back on failure.
- The panel picks the new certificate up without a restart.
- Renewal is automatic after the first success: within 30 days of expiry, or when the host name or the mail
  server is no longer covered.

## Consequences
`hostrixctl` must then use the host name (`HOSTRIX_URL`), not 127.0.0.1 with `--ca-file`.
