#!/usr/bin/env bash
# Build and install a pinned GNU Wget2 release for resource retrieval.
#
# Usage:
#   WGET2_URL="<official tarball URL>" WGET2_SHA256="<sha256>" \
#   bash scripts/install_wget2.sh
#
# The caller supplies the expected checksum; an unverified tarball is never
# built.  The previous binary is kept for rollback.
set -euo pipefail

INSTALL_DIR="${WGET2_INSTALL_DIR:-/opt/deizzen-hostintel}"
BIN_DIR="$INSTALL_DIR/bin"
TARGET="$BIN_DIR/wget2"
PREVIOUS="$BIN_DIR/wget2.previous"
URL="${WGET2_URL:-}"
EXPECTED="${WGET2_SHA256:-}"
VERSION_LABEL="${WGET2_VERSION:-}"

fail() { echo "ERROR: $*" >&2; exit 1; }
[ -n "$URL" ] || fail "WGET2_URL is required"
[ -n "$EXPECTED" ] || fail "WGET2_SHA256 is required; an unverified tarball is never built"
printf '%s' "$EXPECTED" | grep -Eq '^[0-9a-fA-F]{64}$' || fail "WGET2_SHA256 must be 64 hex characters"
for binary in curl sha256sum tar make gcc; do
    command -v "$binary" >/dev/null 2>&1 || fail "$binary is required"
done

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
curl -fsSL --proto '=https' --tlsv1.2 --max-time 180 -o "$workdir/wget2.tar.gz" "$URL" \
    || fail "download failed; check WGET2_URL"
actual="$(sha256sum "$workdir/wget2.tar.gz" | awk '{print $1}')"
[ "$actual" = "$(printf '%s' "$EXPECTED" | tr 'A-F' 'a-f')" ] \
    || fail "checksum mismatch: expected $EXPECTED, got $actual"
tar xzf "$workdir/wget2.tar.gz" -C "$workdir"
source_dir="$(find "$workdir" -maxdepth 1 -type d -name 'wget2-*' | head -n 1)"
[ -n "$source_dir" ] || fail "the tarball did not contain a wget2 source directory"
mkdir -p "$BIN_DIR"
[ -x "$TARGET" ] && cp -p "$TARGET" "$PREVIOUS"
(
    cd "$source_dir"
    ./configure --prefix="$INSTALL_DIR" --disable-doc >/dev/null
    make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)" >/dev/null
    make install >/dev/null
)
version_output="$("$TARGET" --version 2>&1 || true)"
if ! printf '%s' "$version_output" | grep -Eqi 'GNU Wget2[[:space:]]+[0-9]+'; then
    [ -x "$PREVIOUS" ] && mv -f "$PREVIOUS" "$TARGET"
    fail "the installed binary does not identify itself as GNU Wget2"
fi
echo "Installed $TARGET"
echo "Version: ${VERSION_LABEL:-$version_output}"
