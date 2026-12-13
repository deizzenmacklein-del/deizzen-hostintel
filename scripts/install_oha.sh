#!/usr/bin/env bash
# Install a pinned oha release for administrator performance measurements.
#
# oha publishes no checksum file with every release, so the caller supplies the
# expected SHA-256 (recorded in the release runbook) and the script refuses a
# mismatch.  The previous binary is kept for one-command rollback.
#
# Usage:
#   OHA_URL="<official release asset URL>" OHA_SHA256="<sha256>" \
#   bash scripts/install_oha.sh
set -euo pipefail

INSTALL_DIR="${OHA_INSTALL_DIR:-/opt/deizzen-hostintel/bin}"
TARGET="$INSTALL_DIR/oha"
PREVIOUS="$INSTALL_DIR/oha.previous"
URL="${OHA_URL:-}"
EXPECTED="${OHA_SHA256:-}"
VERSION_LABEL="${OHA_VERSION:-}"

fail() { echo "ERROR: $*" >&2; exit 1; }
[ -n "$URL" ] || fail "OHA_URL is required"
[ -n "$EXPECTED" ] || fail "OHA_SHA256 is required; an unverified binary is never installed"
printf '%s' "$EXPECTED" | grep -Eq '^[0-9a-fA-F]{64}$' || fail "OHA_SHA256 must be 64 hex characters"
command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required"

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 -o "$workdir/oha" "$URL" \
    || fail "download failed; check OHA_URL"
actual="$(sha256sum "$workdir/oha" | awk '{print $1}')"
[ "$actual" = "$(printf '%s' "$EXPECTED" | tr 'A-F' 'a-f')" ] \
    || fail "checksum mismatch: expected $EXPECTED, got $actual"
chmod 0755 "$workdir/oha"
version_output="$("$workdir/oha" --version 2>&1 || true)"
printf '%s' "$version_output" | grep -Eqi 'oha[[:space:]]+v?[0-9]+' \
    || fail "the downloaded binary does not identify itself as oha"
mkdir -p "$INSTALL_DIR"
[ -x "$TARGET" ] && cp -p "$TARGET" "$PREVIOUS"
install -m 0755 "$workdir/oha" "$TARGET"
if ! "$TARGET" --version 2>&1 | grep -Eqi 'oha[[:space:]]+v?[0-9]+'; then
    [ -x "$PREVIOUS" ] && mv -f "$PREVIOUS" "$TARGET"
    fail "the installed oha failed its version check"
fi
echo "Installed $TARGET"
echo "Version: ${VERSION_LABEL:-$version_output}"
echo "Rollback: cp -p $PREVIOUS $TARGET"
