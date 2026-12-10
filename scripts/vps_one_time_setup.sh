#!/usr/bin/env bash
# One-time VPS preparation for DEIZZEN HOSTINTEL release-based deployment.
# Run as root on the VPS. This script does NOT restart the service.
# It prepares the deploy user, directories, sudo permissions, and systemd paths.

set -euo pipefail

APP_DIR="/opt/deizzen-hostintel"
SERVICE_NAME="deizzen-hostintel.service"
RELEASES_DIR="$APP_DIR/releases"
CURRENT_LINK="$APP_DIR/current"
DEPLOY_USER="${DEPLOY_USER:-deploy}"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: run this script as root" >&2
    exit 1
fi

# --- persistent directories (never overwrite data) ---------------------------
mkdir -p "$APP_DIR" "$RELEASES_DIR" "$APP_DIR/data" "$APP_DIR/backups" "$APP_DIR/logs"
if [ ! -f "$APP_DIR/.env" ]; then
    echo "WARNING: $APP_DIR/.env not found; create it before deploying" >&2
fi

# --- deploy user -------------------------------------------------------------
if ! id "$DEPLOY_USER" >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash "$DEPLOY_USER"
fi
usermod -aG sudo "$DEPLOY_USER" 2>/dev/null || true

# --- sudo permissions (only service control and read-only checks) -------------
SUDOERS_FILE="/etc/sudoers.d/deizzen-hostintel-deploy"
cat > "$SUDOERS_FILE" <<EOF
$DEPLOY_USER ALL=(ALL) NOPASSWD: /bin/systemctl restart $SERVICE_NAME, /bin/systemctl is-active $SERVICE_NAME, /bin/systemctl is-active --quiet $SERVICE_NAME, /usr/bin/journalctl -u $SERVICE_NAME *
EOF
chmod 0440 "$SUDOERS_FILE"
visudo -cf "$SUDOERS_FILE"

# --- current symlink (points at existing install until first deploy) ----------
if [ ! -L "$CURRENT_LINK" ]; then
    ln -sfn "$APP_DIR" "$CURRENT_LINK"
fi

# --- systemd unit: use release symlink, no restart ---------------------------
UNIT_FILE="/etc/systemd/system/$SERVICE_NAME"
if [ -f "$UNIT_FILE" ]; then
    cp "$UNIT_FILE" "${UNIT_FILE}.bak.$(date +%s)"
    sed -i "s|^WorkingDirectory=.*|WorkingDirectory=$CURRENT_LINK|" "$UNIT_FILE"
    sed -i "s|^ExecStart=.*|ExecStart=$CURRENT_LINK/.venv/bin/python main.py|" "$UNIT_FILE"
    systemctl daemon-reload
    echo "Updated $UNIT_FILE and reloaded systemd (service not restarted)"
else
    echo "WARNING: $UNIT_FILE not found; create it first" >&2
fi

# --- ownership (keep app readable/executable by deploy user) ------------------
chown -R "$DEPLOY_USER:$DEPLOY_USER" "$RELEASES_DIR" 2>/dev/null || true

echo "One-time setup complete. Service was not restarted."
echo "Next: add the deploy user's SSH public key and configure GitHub secrets."
