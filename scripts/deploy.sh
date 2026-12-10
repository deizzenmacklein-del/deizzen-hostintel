#!/usr/bin/env bash
# VPS-side deployment script for DEIZZEN HOSTINTEL.
# Usage: deploy.sh <commit-sha>
# This script is invoked by GitHub Actions over SSH.
# It does not print or handle secrets.

set -euo pipefail

COMMIT_SHA="${1:?commit SHA is required}"

APP_DIR="/opt/deizzen-hostintel"
RELEASES_DIR="$APP_DIR/releases"
CURRENT_LINK="$APP_DIR/current"
SERVICE_NAME="deizzen-hostintel.service"
KEEP_RELEASES=5
HEALTH_WAIT=20

# --- validate input -----------------------------------------------------------
if ! [[ "$COMMIT_SHA" =~ ^[0-9a-f]{40}$ ]]; then
    echo "ERROR: invalid commit SHA: $COMMIT_SHA" >&2
    exit 1
fi

REPO_URL="https://github.com/deizzenmacklein-del/deizzen-hostintel.git"

mkdir -p "$RELEASES_DIR"

# --- remember previous release for rollback ----------------------------------
PREVIOUS_RELEASE=""
if [ -L "$CURRENT_LINK" ]; then
    PREVIOUS_RELEASE="$(readlink -f "$CURRENT_LINK" || true)"
fi

RELEASE_DIR="$RELEASES_DIR/$COMMIT_SHA"

# --- fetch code into a release directory --------------------------------------
if [ ! -d "$RELEASE_DIR" ]; then
    echo "Cloning repository into $RELEASE_DIR"
    git clone --no-checkout "$REPO_URL" "$RELEASE_DIR"
    cd "$RELEASE_DIR"
    git fetch origin "$COMMIT_SHA"
    git checkout --detach "$COMMIT_SHA"
else
    echo "Release $COMMIT_SHA already exists; reusing it"
    cd "$RELEASE_DIR"
fi

# --- link persistent paths (never overwrite VPS data) -------------------------
# .env, data/, backups/, logs/ stay in the top-level app dir.
ln -sfn "$APP_DIR/.env"     "$RELEASE_DIR/.env"
ln -sfn "$APP_DIR/data"     "$RELEASE_DIR/data"
ln -sfn "$APP_DIR/backups"  "$RELEASE_DIR/backups"
ln -sfn "$APP_DIR/logs"     "$RELEASE_DIR/logs"

# --- shared virtual environment ----------------------------------------------
if [ ! -d "$APP_DIR/.venv" ]; then
    python3 -m venv "$APP_DIR/.venv"
fi
ln -sfn "$APP_DIR/.venv" "$RELEASE_DIR/.venv"

echo "Installing or updating dependencies"
"$APP_DIR/.venv/bin/pip" install --quiet --upgrade pip
"$APP_DIR/.venv/bin/pip" install --quiet -r "$RELEASE_DIR/requirements.txt"

# --- basic import check -------------------------------------------------------
"$APP_DIR/.venv/bin/python" -c "import main" >/dev/null

# --- switch current symlink ---------------------------------------------------
ln -sfn "$RELEASE_DIR" "$CURRENT_LINK.new"
mv -Tf "$CURRENT_LINK.new" "$CURRENT_LINK"

# --- restart service ----------------------------------------------------------
echo "Restarting $SERVICE_NAME"
sudo systemctl restart "$SERVICE_NAME"

# --- health checks ------------------------------------------------------------
health_check() {
    if ! sudo systemctl is-active --quiet "$SERVICE_NAME"; then
        return 1
    fi
    sleep "$HEALTH_WAIT"
    if ! sudo systemctl is-active --quiet "$SERVICE_NAME"; then
        return 1
    fi
    # Fail if there are error-level log lines in the last minute.
    if sudo journalctl -u "$SERVICE_NAME" --since "1 minute ago" -p err --no-pager -q | grep -q .; then
        return 1
    fi
    return 0
}

if health_check; then
    echo "Deployment succeeded: $COMMIT_SHA"
    # prune old releases, keep the newest KEEP_RELEASES
    cd "$RELEASES_DIR"
    ls -1t | tail -n +$((KEEP_RELEASES + 1)) | xargs -r rm -rf
    exit 0
fi

echo "ERROR: health check failed for $COMMIT_SHA" >&2

# --- rollback ----------------------------------------------------------------
if [ -n "$PREVIOUS_RELEASE" ] && [ -d "$PREVIOUS_RELEASE" ]; then
    echo "Rolling back to $PREVIOUS_RELEASE"
    ln -sfn "$PREVIOUS_RELEASE" "$CURRENT_LINK.new"
    mv -Tf "$CURRENT_LINK.new" "$CURRENT_LINK"
    sudo systemctl restart "$SERVICE_NAME"
    if health_check; then
        echo "Rollback succeeded"
        exit 1
    fi
    echo "ERROR: rollback health check also failed" >&2
fi

exit 1
