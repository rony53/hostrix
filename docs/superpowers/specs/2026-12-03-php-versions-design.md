# Admin-installed PHP versions

Approved 2026-12-03.

## Intent
An administrator installs any of 10 PHP versions from the panel; customers pick one per domain
(the picker already exists). Laravel sites need Composer and a few more extensions.

## Goals
- Admin page "PHP Versions": 7.1-7.4, 8.0-8.5, with status, support note, Install, Set as default.
- Installs run one at a time; a failure shows its reason.
- Installing does not change the default for new domains or the server's `php` command.
- Warn before installing an end-of-life version; confirm before first adding `ppa:ondrej/php`.
- Admins only, these version numbers only, password required (it adds root-run software).
- Composer: installed by the panel installer, and by the first install from the page.
- Installer also adds `unzip`, `bcmath` and `sqlite3`; a failure never stops the installation.
- Fix: the domain preview page is created 0640, so files uploaded over it stay closed to others.

## Non-goals
Other distributions than Ubuntu on this page; uninstalling versions; PHP 8.4 by default.

## Approaches
1. Admin page, agent starts a fixed installer command in a transient systemd unit (chosen).
2. Install all versions with the panel: no benefit to existing servers, heavy.
3. Manual commands only: no panel control.

## Left to the builder
Status storage, layout of the page.

## Added after review

- Progress records live in `/var/lib/hostrix-php` (root only). `/var/lib/hostrix` belongs to the API user.
- `/etc/apt/preferences.d/hostrix-ondrej-php` keeps the unversioned `php*` packages on the distribution's builds.
- Each install first runs `dpkg --configure -a`; a failed setup stops and disables the new service.
