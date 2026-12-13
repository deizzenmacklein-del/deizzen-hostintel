#!/usr/bin/env bash
# Install a pinned ProjectDiscovery httpx binary for the batch HTTP engine.
#
# The caller supplies the official release asset URL and its checksum, so this
# script never guesses a version or trusts a download.  It refuses to install
# anything whose SHA-256 does not match, and it keeps the previous binary for a
# one-step rollback.
#
# Usage:
#   PD_HTTPX_URL="https://github.com/projectdiscovery/httpx/releases/download/<tag>/<asset>.zip" \
#   PD_HTTPX_SHA256="<sha256 of that asset>" \
#   bash scripts/install_pd_httpx.sh
#
# Optional:
#   PD_HTTPX_INSTALL_DIR   default /opt/deizzen-hostintel/bin
#   PD_HTTPX_VERSION       label recorded by the script (not trusted for checks)
set -euo pipefail

INSTALL_DIR="${PD_HTTPX_INSTALL_DIR:-/opt/deizzen-hostintel/bin}"
TARGET="$INSTALL_DIR/pd-httpx"
PREVIOUS="$INSTALL_DIR/pd-httpx.previous"
URL="${PD_HTTPX_URL:-}"
EXPECTED="${PD_HTTPX_SHA256:-}"
VERSION_LABEL="${PD_HTTPX_VERSION:-}"

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

[ -n "$URL" ] || fail "PD_HTTPX_URL is required (the official release asset URL)"
[ -n "$EXPECTED" ] || fail "PD_HTTPX_SHA256 is required; an unverified binary is never installed"
printf '%s' "$EXPECTED" | grep -Eq '^[0-9a-fA-F]{64}$' \
    || fail "PD_HTTPX_SHA256 must be 64 hexadecimal characters"

for binary in curl sha256sum unzip; do
    command -v "$binary" >/dev/null 2>&1 || fail "$binary is required"
done

workdir="$(mktemp -d)"
cleanup() {
    rm -rf "$workdir"
}
trap cleanup EXIT

echo "Downloading the pinned release asset"
curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 -o "$workdir/asset.zip" "$URL" \
    || fail "download failed; check PD_HTTPX_URL"

actual="$(sha256sum "$workdir/asset.zip" | awk '{print $1}')"
if [ "$actual" != "$(printf '%s' "$EXPECTED" | tr 'A-F' 'a-f')" ]; then
    fail "checksum mismatch: expected $EXPECTED, got $actual"
fi
echo "Checksum verified"

unzip -q "$workdir/asset.zip" -d "$workdir/unpacked" || fail "the asset is not a valid zip"
candidate="$(find "$workdir/unpacked" -type f -name 'httpx' -perm -u+x | head -n 1)"
[ -n "$candidate" ] || fail "no httpx executable found in the archive"

version_output="$("$candidate" -version 2>&1 || true)"
printf '%s' "$version_output" | grep -Eqi 'projectdiscovery|current version|httpx[[:space:]]+v?[0-9]+' \
    || fail "the downloaded binary does not identify itself as ProjectDiscovery httpx"
printf '%s\n' "$version_output" | head -n 3

mkdir -p "$INSTALL_DIR"
staged="$TARGET.new.$$"
install -m 0755 "$candidate" "$staged"

if [ -x "$TARGET" ]; then
    cp -p "$TARGET" "$PREVIOUS"
    echo "Kept the previous binary at $PREVIOUS"
fi

mv -f "$staged" "$TARGET"
# The version banner spans several lines; checking only the first line would
# reject a perfectly good release.  Match the whole output, then present one.
installed_version="$("$TARGET" -version 2>&1 || true)"
if ! printf '%s' "$installed_version" | grep -Eqi 'projectdiscovery|current version|httpx[[:space:]]+v?[0-9]+'; then
    if [ -x "$PREVIOUS" ]; then
        mv -f "$PREVIOUS" "$TARGET"
        fail "the installed binary failed its version check; the previous binary was restored"
    fi
    rm -f "$TARGET"
    fail "the installed binary failed its version check"
fi

echo "Installed $TARGET"
echo "Version: ${VERSION_LABEL:-$(printf '%s' "$installed_version" | grep -Eio 'v?[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)}"
echo "Rollback: cp -p $PREVIOUS $TARGET"
