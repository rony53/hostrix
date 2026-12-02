# Updating Hostrix from the panel

Administrators get an **Update Hostrix** tile. It installs the latest *signed* GitHub release.

## Automatic releases: every push to main
GitHub builds, tests, signs and publishes version `1.1.<run number>` for each push to `main`.
Nothing reaches a server by itself: an administrator still sees the new version and presses **Update**.

One-time setup, on your PC (needs OpenSSH and a logged-in GitHub CLI with admin rights on the repository):
1. `powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -InitCI`
   creates a second signing key, stores its private half as the secret `HOSTRIX_RELEASE_KEY` of the
   `release` environment (usable from `main` only), deletes the local copy and lists the public half in
   `internal/selfupdate/release_signers`.
2. Commit and push that file.
3. Upgrade every server once by hand (see the README), so that it trusts the new key.

**Risk:** whoever can push to `main` or take over the GitHub account can publish code that runs as root on
every server whose administrator presses Update. Protect the account with two-factor authentication. To
withdraw the key, delete its two lines from `release_signers`, delete the secret and upgrade the servers by hand.

The workflow publishes only when the Go tests (including the root tests), the vulnerability scan, the web
build and the migration check pass. Lint and the container install test do not hold a release back.

## One-time setup for releases from your PC
1. `powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Init`
   creates the signing key in `~\.ssh\hostrix_release` and writes the public half to `internal/selfupdate/release_signers`.
2. Commit and push that file.
3. Install this build on the server once by hand (the running version must already contain the key):
   ```bash
   cd /root/hostrix && git checkout -- web/dist && git pull && make web build && install -m 755 dist/hostrix-api dist/hostrix-agent dist/hostrixctl /usr/local/hostrix/bin/ && systemctl restart hostrix-agent hostrix-api
   ```

## Publishing a new version
`powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Version 0.3.0 -Notes "What changed"`

The script builds the UI and programs in Docker, runs the tests, signs `release.json` and creates the GitHub release.
Then open the panel, choose **Update Hostrix**, confirm your password and press **Update**.

## What happens on the server
1. The root agent downloads `release.json` and its signature and verifies it with the built-in key (`ssh-keygen -Y verify`).
2. Only a version newer than the installed one is accepted. The archive must match the signed SHA-256 and contain exactly the three programs.
3. A transient systemd unit (`hostrix-update`) stops the panel, backs up the programs and `panel.db`, installs the new ones and restarts.
4. If the new version does not stay up, the previous programs and database are restored.

Logs: `journalctl -u hostrix-update`. Previous version: `/var/lib/hostrix/updates/previous`.

## Limits
- Only the three programs are replaced. A release that changes system configuration (systemd units, nginx or service setup) still needs manual steps; say so in its notes.
- Websites, mail and databases keep running during an update; only the panel restarts.
- Changes made in the panel between the start of an update and a rollback are lost.
- Whoever holds the private signing key can run code as root on your servers. If it leaks, replace `release_signers` and reinstall by hand.
- Ubuntu/amd64 only.
