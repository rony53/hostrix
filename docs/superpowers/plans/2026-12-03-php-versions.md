# PHP Versions Implementation Plan

Spec: `docs/superpowers/specs/2026-12-03-php-versions-design.md`. Executed natively, one independent review at the end. TDD per task.

1. Preview page 0640; installer optional packages `composer unzip`, `php-bcmath php-sqlite3`.
2. `proto`: `php.catalog`, `php.install` (admin); `install.InstallPHP`; agent subcommand `php-install --version X` (flock, status file); actions.
3. API `GET /server/php`, `POST /server/php/install`, `PUT /server/php/default`; setting `php.default`; UI page.

Review focus: version string injection; two installs at once; apt failure or stopped unit; default
drifting after install; CLI `php` changing; reinstall after failure.
