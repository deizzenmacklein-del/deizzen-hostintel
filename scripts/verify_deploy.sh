#!/usr/bin/env bash
# Post-deploy verification for DEIZZEN HOSTINTEL.
# Usage: verify_deploy.sh <commit-sha>
# Run on the VPS after scripts/deploy.sh. Exits non-zero when the live release
# does not match the requested commit or the service is unhealthy.

set -euo pipefail
umask 022

COMMIT_SHA="${1:?commit SHA is required}"
APP_DIR="${APP_DIR:-/opt/deizzen-hostintel}"
APP_DIR="${APP_DIR%/}"
SERVICE_NAME="${SERVICE_NAME:-deizzen-hostintel.service}"
HEALTH_WAIT="${HEALTH_WAIT:-5}"
BACKUP_GATE_SCRIPT="${PREDEPLOY_BACKUP_SCRIPT:-$APP_DIR/predeploy_backup.py}"
BACKUP_PYTHON="${PREDEPLOY_PYTHON:-python3}"

if ! [[ "$COMMIT_SHA" =~ ^[0-9a-f]{40}$ ]]; then
    echo "ERROR: invalid commit SHA: $COMMIT_SHA" >&2
    exit 1
fi

CURRENT_LINK="$APP_DIR/current"
EXPECTED_RELEASE="$(readlink -f "$APP_DIR/releases/$COMMIT_SHA" 2>/dev/null || true)"
CURRENT_RELEASE="$(readlink -f "$CURRENT_LINK" 2>/dev/null || true)"

if [ -z "$EXPECTED_RELEASE" ] || [ ! -d "$EXPECTED_RELEASE" ]; then
    echo "ERROR: release directory for $COMMIT_SHA is missing" >&2
    exit 1
fi
if [ "$CURRENT_RELEASE" != "$EXPECTED_RELEASE" ]; then
    echo "ERROR: live release is '${CURRENT_RELEASE:-missing}', expected '$EXPECTED_RELEASE'" >&2
    exit 1
fi

if [ ! -d "$CURRENT_RELEASE/.git" ]; then
    echo "ERROR: live release is not a git checkout: $CURRENT_RELEASE" >&2
    exit 1
fi

DEPLOYED_SHA="$(git -C "$CURRENT_RELEASE" rev-parse HEAD)"
if [ "$DEPLOYED_SHA" != "$COMMIT_SHA" ]; then
    echo "ERROR: live release HEAD is $DEPLOYED_SHA, expected $COMMIT_SHA" >&2
    exit 1
fi

if ! sudo systemctl is-active --quiet "$SERVICE_NAME"; then
    echo "ERROR: $SERVICE_NAME is not active after deployment" >&2
    exit 1
fi

sleep "$HEALTH_WAIT"

if ! sudo systemctl is-active --quiet "$SERVICE_NAME"; then
    echo "ERROR: $SERVICE_NAME stopped within ${HEALTH_WAIT}s of deployment" >&2
    exit 1
fi

if [ ! -s "$BACKUP_GATE_SCRIPT" ]; then
    echo "ERROR: pre-deployment backup helper is missing: $BACKUP_GATE_SCRIPT" >&2
    exit 1
fi
if ! "$BACKUP_PYTHON" "$BACKUP_GATE_SCRIPT" --verify-latest \
        --app-dir "$APP_DIR" --expected-commit-sha "$COMMIT_SHA"; then
    echo "ERROR: pre-deployment backup verification failed for $COMMIT_SHA" >&2
    exit 1
fi

# The deploy script already compared journal errors before and after its
# restart. This independent check confirms the live release, service state and
# the pre-deployment backup artifact recorded for this exact commit.
echo "VPS deployment verified"
echo "commit=$DEPLOYED_SHA"
echo "release=$CURRENT_RELEASE"
echo "service=$SERVICE_NAME active"
echo "verified_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
