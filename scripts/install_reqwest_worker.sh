#!/usr/bin/env bash
# Build and install the persistent Rust reqwest worker.
#
# Usage: bash scripts/install_reqwest_worker.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="${REQWEST_INSTALL_DIR:-/opt/deizzen-hostintel/bin}"
TARGET="$INSTALL_DIR/reqwest-worker"
PREVIOUS="$INSTALL_DIR/reqwest-worker.previous"

fail() { echo "ERROR: $*" >&2; exit 1; }
command -v cargo >/dev/null 2>&1 || fail "cargo is required to build the reqwest worker"
(
    cd "$ROOT/workers/reqwest_worker"
    cargo build --release --locked
)
candidate="$ROOT/workers/reqwest_worker/target/release/reqwest-worker"
[ -x "$candidate" ] || fail "the Rust build did not produce reqwest-worker"
version_output="$("$candidate" --version 2>&1 || true)"
printf '%s' "$version_output" | grep -Eqi 'reqwest-worker[[:space:]]+[0-9]+' \
    || fail "the built worker failed its version check"
mkdir -p "$INSTALL_DIR"
[ -x "$TARGET" ] && cp -p "$TARGET" "$PREVIOUS"
install -m 0755 "$candidate" "$TARGET"
echo "Installed $TARGET"
echo "Version: $version_output"
