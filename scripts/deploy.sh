#!/usr/bin/env bash
# VPS-side deployment script for DEIZZEN HOSTINTEL.
# Usage: deploy.sh <commit-sha>
# Invoked by GitHub Actions over SSH. Does not print or handle secrets.

set -euo pipefail
umask 022

COMMIT_SHA="${1:?commit SHA is required}"

APP_DIR="${APP_DIR:-/opt/deizzen-hostintel}"
APP_DIR="${APP_DIR%/}"
RELEASES_DIR="$APP_DIR/releases"
CURRENT_LINK="$APP_DIR/current"
SERVICE_NAME="${SERVICE_NAME:-deizzen-hostintel.service}"
BACKUP_GATE_SCRIPT="${PREDEPLOY_BACKUP_SCRIPT:-$APP_DIR/predeploy_backup.py}"
BACKUP_PYTHON="${PREDEPLOY_PYTHON:-python3}"
KEEP_RELEASES=5
HEALTH_WAIT="${HEALTH_WAIT:-20}"

if ! [[ "$COMMIT_SHA" =~ ^[0-9a-f]{40}$ ]]; then
    echo "ERROR: invalid commit SHA: $COMMIT_SHA" >&2
    exit 1
fi

REPO_URL="${REPO_URL:-https://github.com/deizzenmacklein-del/deizzen-hostintel.git}"

PREVIOUS_RELEASE=""
if [ -L "$CURRENT_LINK" ]; then
    PREVIOUS_RELEASE="$(readlink -f "$CURRENT_LINK" || true)"
fi

# Mandatory pre-deployment database backup gate.  This runs before any release
# checkout, dependency install, symlink switch or service restart.  A failed
# backup or integrity check stops the deployment here.
if [ ! -s "$BACKUP_GATE_SCRIPT" ]; then
    echo "ERROR: pre-deployment backup gate script is missing: $BACKUP_GATE_SCRIPT" >&2
    echo "ERROR: refusing to deploy without a verified backup gate" >&2
    exit 1
fi
BACKUP_ARGS=(--app-dir "$APP_DIR" --commit-sha "$COMMIT_SHA")
if [ -n "$PREVIOUS_RELEASE" ]; then
    BACKUP_ARGS+=(--previous-release "$PREVIOUS_RELEASE")
fi
if ! "$BACKUP_PYTHON" "$BACKUP_GATE_SCRIPT" "${BACKUP_ARGS[@]}"; then
    echo "ERROR: pre-deployment database backup failed; deployment stopped before any application change" >&2
    exit 1
fi

mkdir -p "$RELEASES_DIR"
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
# RapidOCR is installed separately with --no-deps so its opencv-python
# dependency cannot replace the headless build pinned in requirements.txt.
if [ -f "$RELEASE_DIR/requirements-ocr.txt" ]; then
    "$APP_DIR/.venv/bin/python" -m pip install --quiet --no-deps -r "$RELEASE_DIR/requirements-ocr.txt"
fi


# Fixed journal window matches the read-only rule installed on the VPS. The
# before/after baseline ignores errors that already existed before a restart,
# so no extra privileges or dynamic journal arguments are needed.
journal_errors() {
    sudo journalctl -u "$SERVICE_NAME" --since "1 minute ago" -p err --no-pager -q
}

capture_journal_baseline() {
    local target="$1"
    if ! journal_errors > "$target" 2>/dev/null; then
        echo "ERROR: could not read $SERVICE_NAME journal (sudo denied or journalctl failed)" >&2
        return 1
    fi
}

new_journal_errors() {
    local baseline="$1"
    local current="$2"
    if [ -z "$current" ]; then
        return 0
    fi
    if [ -s "$baseline" ]; then
        printf '%s\n' "$current" | grep -Fxv -f "$baseline" || true
    else
        printf '%s\n' "$current"
    fi
}

service_check() {
    if ! sudo systemctl is-active --quiet "$SERVICE_NAME"; then
        return 1
    fi
    sleep "$HEALTH_WAIT"
    if ! sudo systemctl is-active --quiet "$SERVICE_NAME"; then
        return 1
    fi
}

health_check() {
    local baseline="$1"
    local current_errors new_errors

    if ! service_check; then
        return 1
    fi
    if ! current_errors="$(journal_errors 2>/dev/null)"; then
        echo "ERROR: could not read $SERVICE_NAME journal after restart" >&2
        return 1
    fi
    new_errors="$(new_journal_errors "$baseline" "$current_errors")"
    if [ -n "$new_errors" ]; then
        echo "ERROR: service logged new errors after restart:" >&2
        printf '%s\n' "$new_errors" | head -n 20 >&2
        return 1
    fi
    return 0
}

BASELINE_FILE="$(mktemp "${TMPDIR:-/tmp}/hostintel-journal.XXXXXX")"
trap 'rm -f "$BASELINE_FILE"' EXIT

if ! capture_journal_baseline "$BASELINE_FILE"; then
    echo "ERROR: refusing to deploy without a readable journal baseline" >&2
    exit 1
fi

ln -sfn "$RELEASE_DIR" "$CURRENT_LINK.new"
mv -Tf "$CURRENT_LINK.new" "$CURRENT_LINK"

echo "Restarting $SERVICE_NAME"
RESTART_OK=1
if ! sudo systemctl restart "$SERVICE_NAME"; then
    RESTART_OK=0
    echo "ERROR: could not restart $SERVICE_NAME" >&2
fi

if [ "$RESTART_OK" = "1" ] && health_check "$BASELINE_FILE"; then
    echo "Deployment succeeded: $COMMIT_SHA"
    # Record the release that a later failed post-deploy verification should
    # roll back to. Re-deploying the same release must not overwrite it.
    if [ -n "$PREVIOUS_RELEASE" ] && [ "$PREVIOUS_RELEASE" != "$RELEASE_DIR" ]; then
        printf '%s\n' "$PREVIOUS_RELEASE" > "$APP_DIR/.previous-release.tmp"
        mv -f "$APP_DIR/.previous-release.tmp" "$APP_DIR/previous-release"
    fi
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
    ROLLBACK_JOURNAL_CHECK=1
    if ! capture_journal_baseline "$BASELINE_FILE"; then
        echo "WARNING: journal baseline unavailable; rollback will check service state only" >&2
        ROLLBACK_JOURNAL_CHECK=0
    fi
    ln -sfn "$PREVIOUS_RELEASE" "$CURRENT_LINK.new"
    mv -Tf "$CURRENT_LINK.new" "$CURRENT_LINK"
    echo "Restarting $SERVICE_NAME"
    RESTART_OK=1
    if ! sudo systemctl restart "$SERVICE_NAME"; then
        RESTART_OK=0
        echo "ERROR: could not restart $SERVICE_NAME during rollback" >&2
    fi
    if [ "$RESTART_OK" = "1" ]; then
        if [ "$ROLLBACK_JOURNAL_CHECK" = "1" ]; then
            if health_check "$BASELINE_FILE"; then
                echo "Rollback succeeded"
                exit 1
            fi
        elif service_check; then
            echo "Rollback restored the previous release, but the journal could not be checked" >&2
            exit 1
        fi
    fi
    echo "ERROR: rollback health check also failed" >&2
fi

exit 1
