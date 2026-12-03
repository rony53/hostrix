# Recovering from replaced keys

Up to version 1.1.38, `hostrix-agent install --force` wrote a new `/etc/hostrix/master.key`. Data the
panel had encrypted with the old key can no longer be read.

## Was it replaced?

```bash
ls -l --time-style=long-iso /etc/hostrix/master.key
journalctl -u hostrix-api | grep -E "decrypt|message authentication failed" | tail
```

A key much newer than your first installation, together with such messages, means it was replaced.

## Best fix: put the old key back

Take `/etc/hostrix/master.key` from a server snapshot or backup made **before** the forced reinstall.
Copy only that file to the server (here as `/root/old-master.key`), then:

```bash
cp /etc/hostrix/master.key /root/new-master.key
install -o hostrix -g hostrix -m 0400 /root/old-master.key /etc/hostrix/master.key
systemctl restart hostrix-api
```

Anything saved **after** the forced reinstall (a new two-factor setup, a new mail domain, ...) was
encrypted with the new key and has to be set up again. Delete both copies in `/root` when all works.

## Without the old key

| What | Effect | What to do |
|---|---|---|
| Two-factor login | codes from the app are refused | Sign in with a recovery code. Or an administrator resets the password and switches two-factor off. For the administrator: `/usr/local/hostrix/bin/hostrixctl local reset-admin --disable-2fa`. Then turn it on again. |
| Let's Encrypt | installed certificates keep working, but new ones and renewals fail | Remove the stored account (command below); a new one is registered automatically. |
| Git deploy | deployments and webhooks fail | Delete the repository on the **Git** page (files are kept), add it again, and replace the deploy key and webhook at your Git host. |
| Node.js app, the only one in its account with environment variables | cannot be restarted from the panel | Edit it, tick **Replace the environment variables** and enter them again. |
| Two or more running Node.js apps with variables in one account | the panel cannot change or delete them | No fix in the panel yet; the old key is needed. |
| E-mail | the panel cannot add, change or delete mailboxes, or turn e-mail off, for an account that had a mail domain | No fix in the panel yet; the old key is needed. |

Remove the stored Let's Encrypt account:

```bash
runuser -u hostrix -- python3 -c "import sqlite3; db = sqlite3.connect('/var/lib/hostrix/panel.db'); db.execute('DELETE FROM acme_accounts'); db.commit()"
```

The replaced `hostrix.toml` and certificates are not recoverable from the server: restore them from the
snapshot too, or edit the file again and request or upload the certificate.
