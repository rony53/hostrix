#!/usr/bin/env bash
# End-to-end webmail test on a systemd Ubuntu 24.04 container: runs the real installer with
# --mail, then signs in to Roundcube with a mailbox password and with one click from the panel,
# sends and receives a message, and re-runs the installer with --force.
# Requires Docker.   HX_KEEP=1 keeps the container.
set -euo pipefail
cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1
ROOT="$(pwd -W 2>/dev/null || pwd)"
NAME="hostrix-webmail-$$"
IMG="hostrix-it-ubuntu24"
cleanup() { [ "${HX_KEEP:-0}" = "1" ] && { echo "container kept: $NAME"; return; }; docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "== build binaries"
docker run --rm -e GOFLAGS=-buildvcs=false -v "$ROOT":/src -v hx-gomod:/go/pkg/mod -w /src golang:1.26 make build >/dev/null
docker build -q -t "$IMG" test/docker/ubuntu24 >/dev/null
docker run -d --name "$NAME" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock -v "$ROOT/dist":/dist:ro "$IMG" >/dev/null
for i in $(seq 1 60); do
  s="$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)"
  [ "$s" = "running" ] || [ "$s" = "degraded" ] && break
  sleep 1
done
run() { docker exec "$NAME" bash -lc "$*"; }
logs() { run 'journalctl -u nginx -u php8.3-fpm -u dovecot -u "postfix*" -u rspamd -u hostrix-agent -u hostrix-api --no-pager | tail -60; tail -30 /var/lib/hostrix-webmail/logs/* /var/log/php8.3-fpm.log /var/log/nginx/error.log 2>/dev/null' || true; }
fail() { echo "FAIL: $*" >&2; logs; exit 1; }

echo "== real install with e-mail"
OUT="$(run '/dist/hostrix-agent install --bin-dir /dist --hostname panel.test --mail 2>&1')" || { echo "$OUT" | tail -40; fail "installer"; }
echo "$OUT" | grep -i warning && { echo "$OUT" | tail -60; fail "the installer warned"; }
PASS="$(echo "$OUT" | sed -n 's/^ *Password *: *//p')"
[ -n "$PASS" ] || fail "no admin password printed"
sleep 3
run '! dpkg -l apache2 libapache2-mod-php8.3 2>/dev/null | grep -q "^ii"' || fail "Apache was installed"
run 'systemctl is-active nginx php8.3-fpm dovecot postfix rspamd hostrix-api hostrix-agent' >/dev/null || fail "a service is down"
run 'test ! -e /etc/apt/preferences.d/hostrix-webmail' || fail "package pins left behind"

echo "== sign-in, sending and receiving"
docker cp test/webmail/flow.py "$NAME":/tmp/flow.py
run "HX_PASS='$PASS' python3 /tmp/flow.py" || fail "webmail flow"
run '! grep -rqi "open_basedir" /var/lib/hostrix-webmail/logs /var/log/php8.3-fpm.log /var/log/nginx/error.log' || fail "PHP was blocked by open_basedir"

echo "== the browser's panel cookies never reach webmail's PHP"
run 'cd /var/lib/roundcube/public_html && cp -p index.php /root/index.php.keep && printf "<?php echo \"[\", \$_SERVER[\"HTTP_COOKIE\"] ?? \"\", \"]\";\n" > index.php'
sleep 3
GOT="$(run 'curl -sk -H "Cookie: __Host-hx_session=SECRET1; roundcube_sessid=aaa; __Host-hx_user=SECRET2; roundcube_sessauth=bbb" https://127.0.0.1:2095/')"
NONE="$(run 'curl -sk -H "Cookie: __Host-hx_session=SECRET1" https://127.0.0.1:2095/index.php')"
run 'cp -p /root/index.php.keep /var/lib/roundcube/public_html/index.php'
sleep 3
[ "$GOT" = "[roundcube_sessid=aaa; roundcube_sessauth=bbb]" ] || fail "cookies reaching PHP: $GOT"
[ "$NONE" = "[]" ] || fail "cookies reaching PHP: $NONE"
echo "   ok: only webmail's own cookies"

echo "== internals are closed and sign-in attempts are limited"
for p in /config/config.inc.php /SQL/sqlite.initial.sql /installer/ /bin/updatedb.sh /plugins/hostrix_sso/hostrix_sso.php /.htaccess; do
  C="$(run "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:2095$p")"
  [ "$C" = "403" ] || [ "$C" = "404" ] || fail "$p answered $C"
done
CODES="$(run 'for i in $(seq 1 30); do curl -sk -o /dev/null -w "%{http_code} " -d x=1 "https://127.0.0.1:2095/?_task=login"; done')"
echo "$CODES" | grep -q 429 || fail "no limit on sign-in attempts: $CODES"
echo "   ok"

echo "== install --force --mail keeps webmail's key and database"
before="$(run 'sha256sum /var/lib/hostrix-webmail/des.key; python3 -c "import sqlite3;print(sqlite3.connect(\"/var/lib/hostrix-webmail/db/roundcube.db\").execute(\"select count(*) from users\").fetchone()[0])"')"
OUT="$(run '/dist/hostrix-agent install --bin-dir /dist --hostname panel.test --mail --force 2>&1')" || { echo "$OUT" | tail -40; fail "forced install"; }
echo "$OUT" | grep -i "webmail was not set up" && fail "forced install lost webmail"
after="$(run 'sha256sum /var/lib/hostrix-webmail/des.key; python3 -c "import sqlite3;print(sqlite3.connect(\"/var/lib/hostrix-webmail/db/roundcube.db\").execute(\"select count(*) from users\").fetchone()[0])"')"
[ "$before" = "$after" ] || fail "key or database changed: $before / $after"
[ "$(run 'grep -c hostrix-webmail.conf /etc/dovecot/dovecot.conf')" = "1" ] || fail "dovecot include"
sleep 8
run 'curl -sk "https://127.0.0.1:2095/?_task=login" | grep -q rcmloginuser' || fail "login page after forced install"

echo "ALL WEBMAIL CHECKS PASSED"
