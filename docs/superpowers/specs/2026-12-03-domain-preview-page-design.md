# Preview landing page for new domains

Approved 2026-12-03.

## Intent

A newly added domain should show a good-looking preview page straight away, crediting the
author, instead of an empty document root.

## Goals

- When the panel creates the document root of a new primary, addon or subdomain, it also
  writes `index.html` there.
- The page shows "Your site is live", the domain name, a note that uploading files to
  `public_html` replaces it, and an author card: "Mahbub Hasan", "Author".
- One self-contained file: inline styling, soft dark gradient, readable on phones.

## Non-goals and anti-goals

- No backfill for domains that already exist.
- Never overwrite or add to a folder that already exists.
- No external fonts, scripts or requests. No contact details beyond the name.
- Aliases get nothing of their own; they show their parent's site.

## Constraints

- The agent runs privileged and writes inside a user's home: the write must not follow
  symlinks out of the home, and the file must be owned by the account and readable by the
  web server.
- The user's own `index.php` already takes priority (`index index.php index.html index.htm`).

## Approaches

1. **Agent writes the page when it creates the document root** (chosen). Covers every way of
   adding a domain, and the existing "folder did not exist" check protects user files.
2. API sends the page through the file manager after creating the domain. Reuses the jailed
   file operations, but adds a second step that can fail on its own.
3. Nginx serves a shared fallback page. No files in user folders, but the page is not
   visible or editable by the user and the vhost gets more complex.

## Left to the builder

Exact visual styling, where the template lives, and how a failed write is handled.
