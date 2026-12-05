#!/usr/bin/env bash
# End-to-end install test: builds the binaries (host Go or a golang container), boots a
# systemd Ubuntu 24.04 container, runs the real installer and exercises the API + agent for real
# (users, cgroups, nginx, PHP-FPM, TLS, ACME via Pebble, file manager, suspend, delete). Requires Docker.
#   HX_KEEP=1   keep the container for debugging      HX_NO_ACME=1   skip the Pebble/ACME part
#   HX_PROTECTION=1   test Server Protection (firewall, Fail2ban, CrowdSec, ModSecurity) instead of the API flow
set -euo pipefail
cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1                       # Git Bash on Windows: do not rewrite container paths
ROOT="$(pwd -W 2>/dev/null || pwd)"             # Windows-style path when under Git Bash, plain path on Linux
NAME="hostrix-it-$$"
NET="hostrix-itnet-$$"
PEB="hostrix-pebble-$$"
IMG="hostrix-it-ubuntu24"
ACME=0

cleanup() {
  if [ "${HX_KEEP:-0}" = "1" ]; then echo "container kept: $NAME"; return; fi
  docker rm -f "$NAME" "$PEB" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "== build binaries"
mkdir -p dist
if command -v go >/dev/null; then
  make build
else
  docker run --rm -v "$ROOT":/src -v hostrix-gomod:/go/pkg/mod -w /src golang:latest bash -c 'git config --global --add safe.directory /src; make build'
fi

echo "== build target image"
docker build -q -t "$IMG" test/docker/ubuntu24 >/dev/null

NETARGS=()
if [ "${HX_NO_ACME:-0}" != "1" ]; then
  echo "== pull Pebble (Let's Encrypt test CA)"
  if docker pull -q ghcr.io/letsencrypt/pebble:latest >/dev/null 2>&1; then
    docker network create "$NET" >/dev/null
    NETARGS=(--network "$NET")
    ACME=1
  else
    echo "   (could not pull the Pebble image; ACME part will be skipped)"
  fi
fi

echo "== boot systemd container"
# Docker lets any process bind low ports by default; real servers do not, and the agent sandbox must cope.
docker run -d --name "$NAME" "${NETARGS[@]}" --sysctl net.ipv4.ip_unprivileged_port_start=1024 --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw   --tmpfs /run --tmpfs /run/lock -v "$ROOT/dist":/dist:ro "$IMG" >/dev/null
for i in $(seq 1 60); do
  s="$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)"
  [ "$s" = "running" ] || [ "$s" = "degraded" ] && break
  sleep 1
done
echo "   systemd state: $s"

run() { docker exec "$NAME" bash -lc "$*"; }
fail() { echo "FAIL: $*" >&2; run 'journalctl -u hostrix-agent -u hostrix-api --no-pager | tail -40' || true; exit 1; }

echo "== dry run changes nothing"
run '/dist/hostrix-agent install --bin-dir /dist --dry-run' >/dev/null
run 'test ! -e /etc/hostrix' || fail "dry-run created /etc/hostrix"

echo "== real install"
OUT="$(run '/dist/hostrix-agent install --bin-dir /dist --hostname panel.test')" || { echo "$OUT"; fail "installer"; }
echo "$OUT" | tail -12
PASS="$(echo "$OUT" | sed -n 's/^ *Password *: *//p')"
[ -n "$PASS" ] || fail "no admin password printed"

echo "== re-running installer refuses without --force"
run '/dist/hostrix-agent install --bin-dir /dist' >/dev/null 2>&1 && fail "second install must be refused" || true

echo "== services up"
for i in $(seq 1 30); do run 'systemctl is-active hostrix-api hostrix-agent nginx' >/dev/null 2>&1 && break; sleep 1; done
run 'systemctl is-active hostrix-agent' | grep -q active || fail "agent not active"
run 'systemctl is-active hostrix-api'   | grep -q active || fail "api not active"
run 'systemctl is-active nginx'         | grep -q active || fail "nginx not active"
run 'systemctl list-units "php*-fpm.service" --no-legend | grep -q running' || fail "php-fpm not running"

echo "== file permissions"
run 'stat -c "%a %U:%G" /etc/hostrix/agent.key /etc/hostrix/master.key /etc/hostrix/tls/panel.key /run/hostrix/agent.sock'
[ "$(run 'stat -c %a /etc/hostrix/master.key')" = "400" ] || fail "master.key mode"
[ "$(run 'stat -c %a /run/hostrix/agent.sock')" = "660" ] || fail "socket mode"

echo "== agent keeps CAP_SETUID (needed for the tenant file helper)"
run 'P=$(systemctl show -p MainPID --value hostrix-agent); grep -q "^CapEff:.*" /proc/$P/status && capsh --decode=$(grep ^CapEff /proc/$P/status | cut -f2) 2>/dev/null | grep -q cap_setuid || (apt-get install -y -qq libcap2-bin >/dev/null; capsh --decode=$(grep ^CapEff /proc/$P/status | cut -f2) | grep -q cap_setuid)' || fail "agent lost CAP_SETUID"

echo "== doctor"
run 'hostrixctl local doctor' || fail "doctor"

echo "== a forced reinstall keeps keys, configuration and certificates"
run 'echo "# kept by the administrator" >> /etc/hostrix/hostrix.toml'
KEPT='/etc/hostrix/master.key /etc/hostrix/agent.key /etc/hostrix/hostrix.toml /etc/hostrix/tls/panel.crt /etc/hostrix/tls/panel.key /etc/ssl/private/pure-ftpd.pem'
BEFORE="$(run "sha256sum $KEPT; stat -c '%a %U:%G %n' $KEPT")"
OUT="$(run 'systemctl stop hostrix-api hostrix-agent && /dist/hostrix-agent install --bin-dir /dist --force')" || { echo "$OUT"; fail "forced reinstall"; }
AFTER="$(run "sha256sum $KEPT; stat -c '%a %U:%G %n' $KEPT")"
[ "$BEFORE" = "$AFTER" ] || { diff <(echo "$BEFORE") <(echo "$AFTER") || true; fail "forced reinstall changed a file it must keep"; }
echo "$OUT" | grep -q "Password" && fail "forced reinstall printed a new password"
for i in $(seq 1 30); do run 'hostrixctl local doctor' >/dev/null 2>&1 && break; sleep 1; done
run 'hostrixctl local doctor' || fail "doctor after forced reinstall"

if [ "${HX_PROTECTION:-0}" = "1" ]; then
  echo "== server protection (installs the guards from Ubuntu's repositories)"
  run 'mkdir -p /tmp/it'
  docker cp test/integration/protection.py "$NAME":/tmp/it/
  docker cp test/integration/client.py "$NAME":/tmp/it/
  run "HX_PASS='$PASS' python3 /tmp/it/protection.py" || fail "server protection"
  exit 0
fi

ENVS="HX_PASS='$PASS'"
IP="127.0.0.1"
if [ "$ACME" = "1" ]; then
  # Pebble resolves every name through the panel's OWN PowerDNS, so HTTP-01 and the wildcard DNS-01 test
  # exercise our DNS hosting end to end (zones, the A record from the template, _acme-challenge TXT).
  IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$NAME")"
  echo "== start Pebble using the panel's PowerDNS at $IP:53"
  docker run -d --name "$PEB" --network "$NET" --network-alias pebble -e PEBBLE_VA_NOSLEEP=1     -v "$ROOT/test/integration/pebble-config.json":/test/config/pebble-config.json:ro     ghcr.io/letsencrypt/pebble:latest -config /test/config/pebble-config.json -dnsserver "$IP:53" >/dev/null
  docker cp "$PEB":/test/certs/pebble.minica.pem "$ROOT/dist/pebble.minica.pem"
  docker cp "$ROOT/dist/pebble.minica.pem" "$NAME":/etc/hostrix/pebble-ca.pem
  run 'chown root:hostrix /etc/hostrix/pebble-ca.pem; chmod 0640 /etc/hostrix/pebble-ca.pem'
  ENVS="$ENVS HX_ACME_DIR=https://pebble:14000/dir HX_ACME_CA=/etc/hostrix/pebble-ca.pem"
fi
ENVS="$ENVS HX_IP=$IP"

echo "== API flow (python client, TLS pinned to the panel certificate)"
docker cp test/integration/flow.py "$NAME":/tmp/flow.py
run "$ENVS python3 /tmp/flow.py" || fail "api flow"

echo "== unprivileged agent access is refused"
run 'sudo -u nobody python3 -c "import socket;s=socket.socket(socket.AF_UNIX);s.connect(\"/run/hostrix/agent.sock\")"' >/dev/null 2>&1 \
  && fail "nobody could connect to the agent socket" || echo "   ok: nobody cannot connect"

echo "== journal has entries and no secrets"
run 'test -s /var/lib/hostrix/agent/journal.jsonl'
run '! grep -q "longenoughpassword\|correct-horse" /var/lib/hostrix/agent/journal.jsonl /var/log/hostrix/* 2>/dev/null' || fail "password leaked to journal/logs"
run '! journalctl -u hostrix-api -u hostrix-agent --no-pager | grep -q "longenoughpassword\|correct-horse\|PRIVATE KEY"' || fail "secret leaked to the system journal"

echo "ALL INTEGRATION CHECKS PASSED"
