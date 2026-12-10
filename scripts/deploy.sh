#!/usr/bin/env bash
# VPS-side deployment script for DEIZZEN HOSTINTEL.
# Usage: deploy.sh <commit-sha>
# Invoked by GitHub Actions over SSH. Does not print or handle secrets.

set -euo pipefail
umask 022

COMMIT_SHA="${1:?commit SHA is required}"

APP_DIR="/opt/deizzen-hostintel"
RELEASES_DIR="$APP_DIR/releases"
CURRENT_LINK="$APP_DIR/current"
SERVICE_NAME="deizzen-hostintel.service"
KEEP_RELEASES=5
HEALTH_WAIT=20

if ! [[ "$COMMIT_SHA" =~ ^[0-9a-f]{40}$ ]]; then
    echo "ERROR: invalid commit SHA: $COMMIT_SHA" >&2
    exit 1
fi

REPO_URL="https://github.com/deizzenmacklein-del/deizzen-hostintel.git"

mkdir -p "$RELEASES_DIR"

PREVIOUS_RELEASE=""
if [ -L "$CURRENT_LINK" ]; then
    PREVIOUS_RELEASE="$(readlink -f "$CURRENT_LINK" || true)"
fi

RELEASE_DIR="$RELEASES_DIR/$COMMIT_SHA"

if [ ! -d "$RELEASE_DIR" ]; then
    echo "Cloning repository into $RELEASE_DIR"
    git clone --no-checkout "$REPO_URL" "$RELEASE_DIR"
    cd "$RELEASE_DIR"
    git fetch origin "$COMMIT_SHA"
    git -c advice.detachedHead=false checkout --detach "$COMMIT_SHA"
else
    echo "Release $COMMIT_SHA already exists; reusing it"
    cd "$RELEASE_DIR"
fi

# Persistent paths stay in the top-level app dir and are never overwritten.
ln -sfn "$APP_DIR/.env"     "$RELEASE_DIR/.env"
ln -sfn "$APP_DIR/data"     "$RELEASE_DIR/data"
ln -sfn "$APP_DIR/backups"  "$RELEASE_DIR/backups"
ln -sfn "$APP_DIR/logs"     "$RELEASE_DIR/logs"

# Pick a Python interpreter that has the venv module available.
PYTHON_BIN=""
for cand in python3.12 python3.11 python3.10 python3; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import venv, ensurepip" >/dev/null 2>&1; then
        PYTHON_BIN="$cand"
        break
    fi
done
if [ -z "$PYTHON_BIN" ]; then
    echo "ERROR: no Python with venv module found." >&2
    echo "Install python3-venv (e.g. apt install python3-venv or python3.10-venv) as root and retry." >&2
    exit 1
fi

if [ ! -x "$APP_DIR/.venv/bin/python" ] || ! "$APP_DIR/.venv/bin/python" -m pip --version >/dev/null 2>&1; then
    echo "Virtual environment missing or broken; recreating with $PYTHON_BIN"
    rm -rf "$APP_DIR/.venv"
    "$PYTHON_BIN" -m venv "$APP_DIR/.venv"
    if ! "$APP_DIR/.venv/bin/python" -m pip --version >/dev/null 2>&1; then
        echo "ERROR: virtual environment recreation did not provide pip" >&2
        exit 1
    fi
fi
ln -sfn "$APP_DIR/.venv" "$RELEASE_DIR/.venv"

echo "Installing or updating dependencies"
"$APP_DIR/.venv/bin/python" -m pip install --quiet --upgrade pip
"$APP_DIR/.venv/bin/python" -m pip install --quiet -r "$RELEASE_DIR/requirements.txt"


ln -sfn "$RELEASE_DIR" "$CURRENT_LINK.new"
mv -Tf "$CURRENT_LINK.new" "$CURRENT_LINK"

# Moment the unit last became active, in epoch seconds.
service_start_epoch() {
    local stamp epoch
    stamp="$(sudo systemctl show -p ActiveEnterTimestamp --value "$SERVICE_NAME" 2>/dev/null || true)"
    if [ -n "$stamp" ]; then
        epoch="$(date -d "$stamp" +%s 2>/dev/null || true)"
        if [ -n "$epoch" ]; then
            echo "$epoch"
            return 0
        fi
    fi
    return 1
}

echo "Restarting $SERVICE_NAME"
RESTART_EPOCH="$(date +%s)"
sudo systemctl restart "$SERVICE_NAME"

health_check() {
    local since_epoch err_lines
    if ! sudo systemctl is-active --quiet "$SERVICE_NAME"; then
        return 1
    fi
    sleep "$HEALTH_WAIT"
    if ! sudo systemctl is-active --quiet "$SERVICE_NAME"; then
        return 1
    fi
    # Only errors logged after this start can prove the release is broken.
    since_epoch="$(service_start_epoch || true)"
    if [ -z "$since_epoch" ]; then
        since_epoch="$RESTART_EPOCH"
    fi
    if [ -z "$since_epoch" ]; then
        echo "WARNING: service start time unknown; checking the last 2 minutes" >&2
        since_epoch="$(( $(date +%s) - 120 ))"
    fi
    err_lines="$(sudo journalctl -u "$SERVICE_NAME" --since "@$since_epoch" -p err --no-pager -q || true)"
    if [ -n "$err_lines" ]; then
        echo "ERROR: service logged errors after start:" >&2
        printf '%s\n' "$err_lines" | head -n 20 >&2
        return 1
    fi
    return 0
}

if health_check; then
    echo "Deployment succeeded: $COMMIT_SHA"
    # Keep deploy script in sync with the release.
    if [ -f "$RELEASE_DIR/scripts/deploy.sh" ]; then
        cp "$RELEASE_DIR/scripts/deploy.sh" "$APP_DIR/deploy.sh"
        chmod 755 "$APP_DIR/deploy.sh"
    fi
    cd "$RELEASES_DIR"
    ls -1t | tail -n +$((KEEP_RELEASES + 1)) | xargs -r rm -rf
    exit 0
fi

echo "ERROR: health check failed for $COMMIT_SHA" >&2

if [ -n "$PREVIOUS_RELEASE" ] && [ -d "$PREVIOUS_RELEASE" ]; then
    echo "Rolling back to $PREVIOUS_RELEASE"
    ln -sfn "$PREVIOUS_RELEASE" "$CURRENT_LINK.new"
    mv -Tf "$CURRENT_LINK.new" "$CURRENT_LINK"
    RESTART_EPOCH="$(date +%s)"
    sudo systemctl restart "$SERVICE_NAME"
    if health_check; then
        echo "Rollback succeeded"
        exit 1
    fi
    echo "ERROR: rollback health check also failed" >&2
fi

exit 1
