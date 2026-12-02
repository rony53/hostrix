#!/usr/bin/env bash
# Starts a throw-away, fully installed panel in a systemd Ubuntu 24.04 container and publishes the
# panel ports to this machine so the Vite dev UI (npm --prefix web run dev) can log in against it.
#   usage: test/dev/devpanel.sh [admin-password]     (default password: password1234, min 12 chars)
#   stop:  docker rm -f hostrix-dev
# DEV ONLY: the container is disposable and its admin password is whatever you pass here.
set -euo pipefail
cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1
ROOT="$(pwd -W 2>/dev/null || pwd)"
NAME=hostrix-dev
IMG=hostrix-it-ubuntu24
WANT="${1:-password1234}"

mkdir -p dist
if [ "${HX_SKIP_BUILD:-0}" = "1" ]; then :; elif command -v go >/dev/null; then make build; else
  docker run --rm -v "$ROOT":/src -v hostrix-gomod:/go/pkg/mod -w /src golang:latest bash -c 'git config --global --add safe.directory /src; make build'
fi
docker build -q -t "$IMG" test/docker/ubuntu24 >/dev/null
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --sysctl net.ipv4.ip_unprivileged_port_start=1024 -p 127.0.0.1:2087:2087 -p 127.0.0.1:2083:2083 --privileged --cgroupns=host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock -v "$ROOT/dist":/dist:ro "$IMG" >/dev/null
for i in $(seq 1 60); do
  s="$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)"
  [ "$s" = "running" ] || [ "$s" = "degraded" ] && break
  sleep 1
done
OUT="$(docker exec "$NAME" bash -lc '/dist/hostrix-agent install --bin-dir /dist --hostname localhost')"
PASS="$(echo "$OUT" | sed -n 's/^ *Password *: *//p')"
[ -n "$PASS" ] || { echo "$OUT"; echo "installer did not print an admin password" >&2; exit 1; }
for i in $(seq 1 30); do docker exec "$NAME" systemctl is-active hostrix-api >/dev/null 2>&1 && break; sleep 1; done
# change the generated password to the requested one through the real API (policy applies)
docker exec -i -e OLD="$PASS" -e NEW="$WANT" "$NAME" python3 - <<'PY'
import http.cookiejar, json, os, ssl, urllib.request
ctx = ssl.create_default_context(cafile="/etc/hostrix/tls/panel.crt")
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.HTTPSHandler(context=ctx))
def call(path, body, csrf=""):
    r = urllib.request.Request("https://localhost:2087" + path, json.dumps(body).encode(), {"Content-Type": "application/json", "X-CSRF-Token": csrf})
    return json.load(op.open(r))
t = call("/api/v1/auth/login", {"username": "admin", "password": os.environ["OLD"]})["csrf_token"]
call("/api/v1/auth/password", {"current": os.environ["OLD"], "new": os.environ["NEW"]}, t)
print("admin password changed")
PY
echo "panel ready: https://127.0.0.1:2087   user: admin   password: $WANT"
