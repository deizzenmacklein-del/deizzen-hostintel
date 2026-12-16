#!/usr/bin/env bash
# One-time VPS preparation for DEIZZEN HOSTINTEL release-based deployment.
# Run as root on the VPS. This script does NOT restart the service.
# It prepares the deploy user, directories, permissions, sudo rights, and paths.

set -euo pipefail

APP_DIR="/opt/deizzen-hostintel"
SERVICE_NAME="deizzen-hostintel.service"
RELEASES_DIR="$APP_DIR/releases"
CURRENT_LINK="$APP_DIR/current"
DEPLOY_USER="${DEPLOY_USER:-hostintel-deploy}"
SERVICE_USER="hostintel"
PROD_BRANCH="freebuff/aca499fa7a22c75412d6f4cf"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: run this script as root" >&2
    exit 1
fi

# Ensure the Python venv module is available (one-time, as root).
if ! python3 -c "import venv, ensurepip" >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
        echo "Installing python3-venv"
        apt-get update
        apt-get install -y python3-venv
    else
        echo "WARNING: python3-venv missing and apt-get not found; install it manually" >&2
    fi
fi

# --- service user and group ---------------------------------------------------
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$APP_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi
if ! getent group "$SERVICE_USER" >/dev/null 2>&1; then
    groupadd "$SERVICE_USER"
fi

# --- deploy user --------------------------------------------------------------
if ! id "$DEPLOY_USER" >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash "$DEPLOY_USER"
fi
# The deployment account joins the hostintel group so the pre-deployment
# backup gate can read the database and write only the backup drop directory.
# Application data remains read-only for the deployment account.
if ! id -nG "$DEPLOY_USER" | tr ' ' '\n' | grep -qx "$SERVICE_USER"; then
    usermod -aG "$SERVICE_USER" "$DEPLOY_USER"
fi

# --- persistent directories ----------------------------------------------------
mkdir -p "$APP_DIR" "$RELEASES_DIR" "$APP_DIR/data" "$APP_DIR/backups" "$APP_DIR/backups/predeploy" "$APP_DIR/logs"

# Group-writable app tree (setgid keeps the group on new files).
# Deployment account owns application code and release directories.
chown "$DEPLOY_USER:$DEPLOY_USER" "$APP_DIR" "$RELEASES_DIR"
chmod 0755 "$APP_DIR" "$RELEASES_DIR"

# Only the service account owns persistent application data.  The deploy
# account gets group read access; predeploy backup drop directory is group
# writable so the read-only backup gate can record its verified copy there.
chown "$SERVICE_USER:$SERVICE_USER" "$APP_DIR/data" "$APP_DIR/backups" "$APP_DIR/backups/predeploy" "$APP_DIR/logs"
chmod 0750 "$APP_DIR/data" "$APP_DIR/backups" "$APP_DIR/logs"
chmod 0770 "$APP_DIR/backups/predeploy"

if [ -f "$APP_DIR/.env" ]; then
    chown "$SERVICE_USER:$SERVICE_USER" "$APP_DIR/.env"
    chmod 0640 "$APP_DIR/.env"
fi

# Shared virtual environment.
PYTHON_BIN=""
for cand in python3.12 python3.11 python3.10 python3; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import venv, ensurepip" >/dev/null 2>&1; then
        PYTHON_BIN="$cand"
        break
    fi
done
if [ ! -d "$APP_DIR/.venv" ]; then
    if [ -n "$PYTHON_BIN" ]; then
        echo "Creating shared virtual environment with $PYTHON_BIN"
        "$PYTHON_BIN" -m venv "$APP_DIR/.venv"
    else
        echo "WARNING: no Python with venv module found. Install python3-venv (e.g. apt install python3-venv) as root, then re-run this script." >&2
    fi
fi
if [ -d "$APP_DIR/.venv" ]; then
    # Deployment account manages packages; service account gets read/execute access.
    chown -R "$DEPLOY_USER:$DEPLOY_USER" "$APP_DIR/.venv"
    find "$APP_DIR/.venv" -type d -exec chmod 755 {} +
    find "$APP_DIR/.venv" -type f -exec chmod 644 {} +
    find "$APP_DIR/.venv/bin" -type f -exec chmod 755 {} +
fi

# --- sudo permissions (service control and read-only checks only) -------------
SUDOERS_FILE="/etc/sudoers.d/deizzen-hostintel-deploy"
cat > "$SUDOERS_FILE" <<EOF
$DEPLOY_USER ALL=(ALL) NOPASSWD: /bin/systemctl restart $SERVICE_NAME, /bin/systemctl is-active --quiet $SERVICE_NAME, /usr/bin/systemctl restart $SERVICE_NAME, /usr/bin/systemctl is-active --quiet $SERVICE_NAME, /usr/bin/journalctl -u $SERVICE_NAME --since 1 minute ago -p err --no-pager -q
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
    cat > "$UNIT_FILE" <<EOF
[Unit]
Description=DEIZZEN HOSTINTEL
After=network.target

[Service]
Type=simple
User=$SERVICE_USER
WorkingDirectory=$CURRENT_LINK
EnvironmentFile=$APP_DIR/.env
ExecStart=$CURRENT_LINK/.venv/bin/python main.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    echo "Created $UNIT_FILE (not enabled or started)"
fi

echo "One-time setup complete. Service was not restarted."
echo "Deploy user: $DEPLOY_USER (separate from private service account)"
echo "IMPORTANT: create $APP_DIR/.env with real values before the first deploy."
echo "Next: add $DEPLOY_USER SSH public key and set GitHub secrets DEPLOY_HOST, DEPLOY_PORT, DEPLOY_USER, DEPLOY_SSH_KEY."
