# Server host name and nameservers in the admin panel

## Intent
An administrator sets the server's host name and its two nameservers (ns1, ns2) on one admin screen.

## Approaches
1. New screen only stores values. Small, but the server and old zones do not change.
2. **Chosen (approved by the user):** Save also changes the Linux host name, updates all DNS zones at once,
   and adds address records for ns1, ns2 and the host name when their domain is hosted here.
3. Move everything into the DNS page. Rejected: the user asked for an admin panel place, and the host name is not a DNS setting.

## Decisions
- Administrators only, signed in (no API tokens), never while impersonating.
- Values: host name = `panel.hostname` (and the Linux host name); nameservers = existing `dns.ns1`, `dns.ns2`.
- Host name: full name such as `server.example.com`, at most 64 characters. Sent to the system only when it changed.
- ns1 required, ns2 optional, they must differ.
- Host name change: `hostnamectl`, the `127.0.1.1` line in `/etc/hosts`, and a cloud-init setting so a reboot keeps it.
  Panel, FTP and mail certificates and mail settings are not changed.
- Address records: A (and AAAA if the server has IPv6), managed by the panel, in the closest hosted zone.
  A record the administrator or customer made on the same name is left alone and reported. New zones get them too.
- Saving ns1/ns2 on the DNS page updates zones the same way.
- If DNS hosting is off or not configured, names are saved and zones are left alone, with a warning.

## Not included
Registrar changes, glue records, reverse DNS: the documentation tells the user what to do.
