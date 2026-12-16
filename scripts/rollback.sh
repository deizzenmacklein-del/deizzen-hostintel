#!/usr/bin/env bash
# Roll back DEIZZEN HOSTINTEL to the release recorded by scripts/deploy.sh.
# Usage: rollback.sh
# Called by the deployment workflow only when post-deploy verification fails.

set -euo pipefail
umask 022

APP_DIR="${APP_DIR:-/opt/deizzen-hostintel}"
APP_DIR="${APP_DIR%/}"
SERVICE_NAME="${SERVICE_NAME:-deizzen-hostintel.service}"
HEALTH_WAIT="${HEALTH_WAIT:-20}"
CURRENT_LINK="$APP_DIR/current"
PREVIOUS_FILE="$APP_DIR/previous-release"

if [ ! -s "$PREVIOUS_FILE" ]; then
    echo "ERROR: no recorded previous release; cannot roll back automatically" >&2
    exit 1
fi

PREVIOUS_RAW="$(cat "$PREVIOUS_FILE")"
PREVIOUS_RELEASE="$(readlink -f "$PREVIOUS_RAW" 2>/dev/null || true)"
if [ -z "$PREVIOUS_RELEASE" ]; then
    echo "ERROR: recorded previous release does not exist: $PREVIOUS_RAW" >&2
    exit 1
fi
case "$PREVIOUS_RELEASE" in
    "$APP_DIR"/releases/*) ;;
    *)
        echo "ERROR: recorded previous release is outside $APP_DIR/releases: $PREVIOUS_RELEASE" >&2
        exit 1
        ;;
esac

if [ ! -d "$PREVIOUS_RELEASE" ]; then
    echo "ERROR: previous release directory is missing: $PREVIOUS_RELEASE" >&2
    exit 1
fi

CURRENT_RELEASE="$(readlink -f "$CURRENT_LINK" 2>/dev/null || true)"
if [ "$PREVIOUS_RELEASE" = "$CURRENT_RELEASE" ]; then
    echo "ERROR: current release and previous release are the same; nothing to roll back" >&2
    exit 1
fi

# Fixed journal window matches the read-only rule installed on the VPS. The
# baseline captured before the rollback restart ignores errors from the failed
# release, so only errors after the rollback count.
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
        echo "ERROR: could not read $SERVICE_NAME journal after rollback" >&2
        return 1
    fi
    new_errors="$(new_journal_errors "$baseline" "$current_errors")"
    if [ -n "$new_errors" ]; then
        echo "ERROR: $SERVICE_NAME logged new errors after the rollback restart:" >&2
        printf '%s\n' "$new_errors" | head -n 20 >&2
        return 1
    fi
    return 0
}

BASELINE_FILE="$(mktemp "${TMPDIR:-/tmp}/hostintel-rollback-journal.XXXXXX")"
trap 'rm -f "$BASELINE_FILE"' EXIT

JOURNAL_CHECK=1
if ! capture_journal_baseline "$BASELINE_FILE"; then
    echo "WARNING: journal baseline unavailable; rollback will check service state only" >&2
    JOURNAL_CHECK=0
fi

BACKUP_GATE_SCRIPT="${PREDEPLOY_BACKUP_SCRIPT:-$APP_DIR/predeploy_backup.py}"
BACKUP_PYTHON="${PREDEPLOY_PYTHON:-python3}"
if [ -s "$BACKUP_GATE_SCRIPT" ]; then
    echo "Pre-deployment backup metadata (use this backup if a database restore is needed):"
    if ! "$BACKUP_PYTHON" "$BACKUP_GATE_SCRIPT" --show-latest --app-dir "$APP_DIR"; then
        echo "WARNING: could not read pre-deployment backup metadata; inspect $APP_DIR/backups/predeploy/" >&2
    fi
else
    echo "WARNING: pre-deployment backup helper is missing; inspect $APP_DIR/backups/predeploy/" >&2
fi

echo "Rolling back from '${CURRENT_RELEASE:-unknown}' to '$PREVIOUS_RELEASE'"
ln -sfn "$PREVIOUS_RELEASE" "$CURRENT_LINK.new"
mv -Tf "$CURRENT_LINK.new" "$CURRENT_LINK"

echo "Restarting $SERVICE_NAME"
RESTART_OK=1
if ! sudo systemctl restart "$SERVICE_NAME"; then
    RESTART_OK=0
    echo "ERROR: could not restart $SERVICE_NAME during rollback" >&2
fi

if [ "$RESTART_OK" != "1" ]; then
    echo "ERROR: rollback restart failed; current release files were switched but the running service was not confirmed" >&2
    exit 1
elif [ "$JOURNAL_CHECK" = "1" ]; then
    if ! health_check "$BASELINE_FILE"; then
        echo "ERROR: rollback health check failed; manual attention is required" >&2
        exit 1
    fi
elif service_check; then
    echo "WARNING: rollback restored the previous release, but the journal could not be checked" >&2
else
    echo "ERROR: rollback service check failed; manual attention is required" >&2
    exit 1
fi

rm -f "$PREVIOUS_FILE"

echo "Rollback succeeded: $PREVIOUS_RELEASE"
echo "rolled_back_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
