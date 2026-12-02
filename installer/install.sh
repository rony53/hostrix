#!/usr/bin/env bash
# Hostrix bootstrap installer.
#   curl -sSL https://<your-host>/install.sh | sudo bash
#   curl -sSL https://<your-host>/install.sh | sudo bash -s -- --hostname panel.example.com
#
# This script is intentionally tiny. It only: checks the OS, downloads the signed release,
# verifies it, and hands over to `hostrix-agent install` (Go code, unit-tested).
# Review it before piping to bash, or use the manual steps in docs/install-guide.md.
set -euo pipefail

HOSTRIX_BASE_URL="${HOSTRIX_BASE_URL:-https://github.com/hostrix/hostrix/releases/latest/download}"
# Release signing key (minisign). MUST be replaced with the real public key when releases are cut;
# the installer refuses to run with the placeholder unless HOSTRIX_SKIP_VERIFY=1 (development only).
HOSTRIX_PUBKEY="${HOSTRIX_PUBKEY:-REPLACE_WITH_RELEASE_MINISIGN_PUBLIC_KEY}"

LOCAL_TARBALL=""
PASSTHRU=()
while [ $# -gt 0 ]; do
  case "$1" in
    --local) LOCAL_TARBALL="${2:?--local needs a path}"; shift 2 ;;   # install from an already-built tarball
    *) PASSTHRU+=("$1"); shift ;;
  esac
done

die() { echo "install.sh: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run as root (use sudo)"
[ "$(uname -s)" = "Linux" ] || die "Linux only"

case "$(uname -m)" in
  x86_64|amd64)  ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac

. /etc/os-release 2>/dev/null || die "cannot read /etc/os-release"
case "${ID:-}" in
  ubuntu|debian|almalinux|rocky) : ;;
  *) die "unsupported distribution '${ID:-unknown}' (supported: Ubuntu 24.04+, Debian 13+, AlmaLinux/Rocky 9+)" ;;
esac

command -v systemctl >/dev/null || die "systemd is required"

WORK="$(mktemp -d /tmp/hostrix-install.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
chmod 700 "$WORK"

if [ -n "$LOCAL_TARBALL" ]; then
  [ -f "$LOCAL_TARBALL" ] || die "no such file: $LOCAL_TARBALL"
  cp "$LOCAL_TARBALL" "$WORK/hostrix.tar.gz"
  echo "Using local tarball (signature check skipped for --local)."
else
  TARBALL="hostrix-linux-${ARCH}.tar.gz"
  echo "Downloading ${TARBALL} ..."
  curl -fsSL --proto '=https' --tlsv1.2 -o "$WORK/hostrix.tar.gz"     "${HOSTRIX_BASE_URL}/${TARBALL}"
  curl -fsSL --proto '=https' --tlsv1.2 -o "$WORK/hostrix.tar.gz.minisig" "${HOSTRIX_BASE_URL}/${TARBALL}.minisig"

  if [ "${HOSTRIX_SKIP_VERIFY:-0}" = "1" ]; then
    echo "WARNING: signature verification skipped (HOSTRIX_SKIP_VERIFY=1)" >&2
  else
    [ "$HOSTRIX_PUBKEY" != "REPLACE_WITH_RELEASE_MINISIGN_PUBLIC_KEY" ] || die "release public key not configured; refusing to install unverified code"
    if ! command -v minisign >/dev/null; then
      echo "Installing minisign for signature verification ..."
      case "$ID" in
        ubuntu|debian) DEBIAN_FRONTEND=noninteractive apt-get install -y -qq minisign >/dev/null ;;
        *)             dnf install -y -q minisign >/dev/null || die "install minisign manually (EPEL) and retry" ;;
      esac
    fi
    minisign -Vm "$WORK/hostrix.tar.gz" -P "$HOSTRIX_PUBKEY" -x "$WORK/hostrix.tar.gz.minisig" >/dev/null \
      || die "signature verification FAILED - aborting"
    echo "Signature OK."
  fi
fi

mkdir "$WORK/pkg"
tar -xzf "$WORK/hostrix.tar.gz" -C "$WORK/pkg" --no-same-owner
for b in hostrix-api hostrix-agent hostrixctl; do
  [ -x "$WORK/pkg/$b" ] || die "release is missing $b"
done

exec "$WORK/pkg/hostrix-agent" install --bin-dir "$WORK/pkg" "${PASSTHRU[@]}"
