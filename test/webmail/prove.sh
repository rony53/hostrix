#!/usr/bin/env bash
# Checks on a real Ubuntu 24.04 what one-click webmail sign-in relies on: Dovecot accepts a
# temporary per-mailbox password from this machine only, for reading and for sending.
# Requires Docker.   HX_KEEP=1 keeps the container.
#
# Facts found here (Ubuntu 24.04, Dovecot 2.3.21): roundcube-core 1.6.6+dfsg-2ubuntu0.1 (universe,
# also in noble-security); document root /var/lib/roundcube/public_html; schema
# /usr/share/roundcube/SQL/sqlite.initial.sql; plugins /var/lib/roundcube/plugins; settings
# /etc/roundcube/config.inc.php. Installing php8.3-fpm in the same step or before it keeps the
# "php" meta package from pulling in Apache.
set -euo pipefail
cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1
NAME="hostrix-webmail-$$"
IMG="hostrix-it-ubuntu24"
cleanup() { [ "${HX_KEEP:-0}" = "1" ] && { echo "container kept: $NAME"; return; }; docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker build -q -t "$IMG" test/docker/ubuntu24 >/dev/null
docker run -d --name "$NAME" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock "$IMG" >/dev/null
sleep 5
run() { docker exec "$NAME" bash -lc "$*"; }

echo "== install packages"
run 'export DEBIAN_FRONTEND=noninteractive
printf "#!/bin/sh\nexit 101\n" > /usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d
echo "roundcube-core roundcube/dbconfig-install boolean false" | debconf-set-selections
apt-get update -qq >/dev/null
apt-get install -y -qq nginx php8.3-fpm postfix postfix-sqlite dovecot-imapd dovecot-pop3d dovecot-lmtpd dovecot-sqlite openssl >/tmp/a.log 2>&1 || { tail -20 /tmp/a.log; exit 1; }
apt-get install -y -qq --no-install-recommends roundcube-core roundcube-sqlite3 php8.3-sqlite3 >/tmp/r.log 2>&1 || { tail -20 /tmp/r.log; exit 1; }
rm /usr/sbin/policy-rc.d'
run '! dpkg -l apache2 libapache2-mod-php8.3 2>/dev/null | grep -q "^ii"' || { echo "FAIL: Apache was installed"; exit 1; }
run 'test -f /var/lib/roundcube/public_html/index.php && test -f /usr/share/roundcube/SQL/sqlite.initial.sql'

echo "== configure mail as Hostrix does, plus the second password source"
docker exec -i "$NAME" bash -s <<'SETUP'
set -e
mkdir -p /etc/hostrix/mail /var/lib/hostrix-mail /home/tenant/mail
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=mail.example.test -keyout /etc/hostrix/mail/tls.key -out /etc/hostrix/mail/tls.crt 2>/dev/null
useradd -u 20001 -d /home/tenant -s /usr/sbin/nologin tenant
chown -R tenant: /home/tenant
REAL="$(doveadm pw -s BLF-CRYPT -p real-password-123)"
TEMP="$(doveadm pw -s BLF-CRYPT -p temp-password-456)"
python3 - "$REAL" "$TEMP" <<'PY'
import sqlite3, sys, time
db = sqlite3.connect('/var/lib/hostrix-mail/mail.db')
db.executescript('''
CREATE TABLE domains (name TEXT PRIMARY KEY, owner_uid INTEGER NOT NULL, selector TEXT NOT NULL);
CREATE TABLE mailboxes (address TEXT PRIMARY KEY, domain TEXT NOT NULL, owner_uid INTEGER NOT NULL,
 uid INTEGER NOT NULL, gid INTEGER NOT NULL, home TEXT NOT NULL, password TEXT NOT NULL, quota_rule TEXT NOT NULL, login INTEGER NOT NULL);
CREATE TABLE webmail_logins (address TEXT PRIMARY KEY, password TEXT NOT NULL, expires INTEGER NOT NULL);''')
db.execute("INSERT INTO domains VALUES ('example.test',20001,'hostrix')")
for a in ('info', 'other'):
    db.execute("INSERT INTO mailboxes VALUES (?, 'example.test', 20001, 20001, 20001, ?, ?, '*:storage=0', 1)",
               (a+'@example.test', '/home/tenant/mail/'+a, sys.argv[1]))
db.execute("INSERT INTO webmail_logins VALUES ('info@example.test', ?, ?)", (sys.argv[2], int(time.time())+600))
db.commit()
PY
usermod -aG postfix dovecot
chmod 751 /var/lib/hostrix-mail; chown root:postfix /var/lib/hostrix-mail/mail.db; chmod 640 /var/lib/hostrix-mail/mail.db
cat > /etc/dovecot/dovecot.conf <<'C'
protocols = imap pop3 lmtp
ssl = required
ssl_cert = </etc/hostrix/mail/tls.crt
ssl_key = </etc/hostrix/mail/tls.key
disable_plaintext_auth = yes
auth_mechanisms = plain login
auth_username_format = %Lu
mail_location = maildir:~/Maildir
first_valid_uid = 10000
passdb {
  driver = sql
  args = /etc/dovecot/hostrix-sql.conf.ext
}
userdb {
  driver = sql
  args = /etc/dovecot/hostrix-sql.conf.ext
}
service auth {
  extra_groups = postfix
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
service auth-worker {
  extra_groups = postfix
}
!include_try /etc/dovecot/hostrix-webmail.conf
C
cat > /etc/dovecot/hostrix-sql.conf.ext <<'C'
driver = sqlite
connect = /var/lib/hostrix-mail/mail.db
password_query = SELECT address AS user, password FROM mailboxes WHERE address = '%u' AND login = 1
user_query = SELECT uid, gid, home, quota_rule FROM mailboxes WHERE address = '%u'
C
cat > /etc/dovecot/hostrix-webmail.conf <<'C'
passdb {
  driver = sql
  args = /etc/dovecot/hostrix-webmail-sql.conf.ext
}
C
cat > /etc/dovecot/hostrix-webmail-sql.conf.ext <<'C'
driver = sqlite
connect = /var/lib/hostrix-mail/mail.db
password_query = SELECT m.address AS user, w.password, '127.0.0.1,::1' AS allow_nets FROM webmail_logins w JOIN mailboxes m ON m.address = w.address WHERE m.address = '%u' AND m.login = 1 AND w.expires > CAST(strftime('%%s','now') AS INTEGER)
C
postconf -e 'virtual_mailbox_domains=proxy:sqlite:/etc/postfix/d.cf' 'virtual_mailbox_maps=proxy:sqlite:/etc/postfix/m.cf' \
 'smtpd_sender_login_maps=proxy:sqlite:/etc/postfix/s.cf' 'smtpd_relay_restrictions=permit_sasl_authenticated,reject_unauth_destination' \
 'smtpd_tls_cert_file=/etc/hostrix/mail/tls.crt' 'smtpd_tls_key_file=/etc/hostrix/mail/tls.key' 'smtpd_tls_security_level=may' \
 'smtpd_tls_auth_only=yes' 'smtpd_sasl_type=dovecot' 'smtpd_sasl_path=private/auth' 'smtpd_sasl_auth_enable=no' 'myhostname=mail.example.test' 'mydestination=localhost'
for p in 'd.cf:SELECT 1 FROM domains WHERE name='"'"'%s'"'" 'm.cf:SELECT 1 FROM mailboxes WHERE address='"'"'%s'"'" 's.cf:SELECT address FROM mailboxes WHERE address='"'"'%s'"'"' AND login=1'; do
  printf 'dbpath = /var/lib/hostrix-mail/mail.db\nquery = %s\n' "${p#*:}" > "/etc/postfix/${p%%:*}"
done
postconf -M 'submission/inet=submission inet n - y - - smtpd'
for p in smtpd_sasl_auth_enable=yes smtpd_relay_restrictions=permit_sasl_authenticated,reject smtpd_sender_restrictions=reject_sender_login_mismatch smtpd_tls_security_level=encrypt; do
  postconf -P "submission/inet/$p"
done
systemctl restart dovecot postfix
SETUP
sleep 3

echo "== checks"
docker exec -i "$NAME" python3 - <<'PY' || { docker exec "$NAME" bash -lc 'journalctl -u dovecot -u postfix* --no-pager | tail -30'; exit 1; }
import imaplib, smtplib, sqlite3, ssl, subprocess, sys, time
ip = subprocess.check_output(['hostname', '-I']).split()[0].decode()
tls = ssl.create_default_context(); tls.check_hostname = False; tls.verify_mode = ssl.CERT_NONE
USER, REAL, TEMP = 'info@example.test', 'real-password-123', 'temp-password-456'
failed = 0

def imap(host, password, secure):
    try:
        c = imaplib.IMAP4_SSL(host, 993, ssl_context=tls) if secure else imaplib.IMAP4(host, 143)
        c.login(USER, password); c.select('INBOX'); c.logout(); return True
    except imaplib.IMAP4.error:
        return False

def smtp(host, password, sender=USER):
    c = smtplib.SMTP(host, 587, timeout=60)
    try:
        c.starttls(context=tls); c.login(USER, password)
        if c.mail(sender)[0] != 250: return False
        return c.rcpt(USER)[0] == 250
    except smtplib.SMTPAuthenticationError:
        return False
    finally:
        c.close()

def check(name, got, want):
    global failed
    print(('   ok: ' if got == want else '   FAIL: ') + name)
    failed += got != want

check('mailbox password reads from this machine', imap('127.0.0.1', REAL, False), True)
check('mailbox password reads from the network', imap(ip, REAL, True), True)
check('temporary password reads from this machine', imap('127.0.0.1', TEMP, False), True)
check('temporary password sends from this machine', smtp('127.0.0.1', TEMP), True)
check('temporary password cannot send as another address', smtp('127.0.0.1', TEMP, 'other@example.test'), False)
check('temporary password cannot read from the network', imap(ip, TEMP, True), False)
check('temporary password cannot send from the network', smtp(ip, TEMP), False)
db = sqlite3.connect('/var/lib/hostrix-mail/mail.db')
db.execute("UPDATE mailboxes SET login = 0 WHERE address = ?", (USER,)); db.commit()
check('suspended mailbox: temporary password refused', imap('127.0.0.1', TEMP, False), False)
db.execute("UPDATE mailboxes SET login = 1 WHERE address = ?", (USER,))
db.execute("UPDATE webmail_logins SET expires = ?", (int(time.time()) - 1,)); db.commit()
check('expired temporary password refused', imap('127.0.0.1', TEMP, False), False)
check('mailbox password still works', imap('127.0.0.1', REAL, False), True)
sys.exit(1 if failed else 0)
PY
echo "ALL WEBMAIL CHECKS PASSED"
