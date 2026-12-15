#!/usr/bin/env bash
# Install the pinned HTTPie CLI used by the API diagnostics engine.
#
# Usage: bash scripts/install_httpie.sh [python-executable]
set -euo pipefail

PYTHON="${1:-python3}"
VERSION="${HTTPIE_VERSION:-3.2.4}"
command -v "$PYTHON" >/dev/null 2>&1 || { echo "ERROR: $PYTHON not found" >&2; exit 1; }
"$PYTHON" -m pip install --upgrade "httpie==$VERSION"
"$PYTHON" -m httpie --version
