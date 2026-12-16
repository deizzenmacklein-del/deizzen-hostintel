# Deployment Guide

## Automated deployment

Production deploys from the `freebuff/aca499fa7a22c75412d6f4cf` branch. Apply
the `deploy` label to an authorized pull request; GitHub Actions tests the
exact commit, merges it, deploys over SSH and verifies the live release. A
failed health check rolls back to the previous release. See
[`docs/DELIVERY_AUTOMATION.md`](docs/DELIVERY_AUTOMATION.md) for the full flow,
required GitHub settings and manual recovery commands.

The deployment workflow requires these repository secrets: `DEPLOY_HOST`,
`DEPLOY_PORT`, `DEPLOY_USER` and `DEPLOY_SSH_KEY`.

## VPS requirements

- Ubuntu 22.04+ recommended
- Python 3.11+
- 1 GB RAM minimum, 2 GB recommended
- systemd

## Installation

1. Clone repo to /opt/deizzen-hostintel
2. python3 -m venv .venv
3. .venv/bin/pip install -r requirements.txt && .venv/bin/pip install --no-deps -r requirements-ocr.txt
4. cp .env.example .env && edit .env
5. .venv/bin/python main.py (test)

## systemd service

Create /etc/systemd/system/deizzen-hostintel.service:

[Unit]
Description=DEIZZEN HOSTINTEL
After=network.target

[Service]
Type=simple
User=hostintel
WorkingDirectory=/opt/deizzen-hostintel
EnvironmentFile=/opt/deizzen-hostintel/.env
ExecStart=/opt/deizzen-hostintel/.venv/bin/python main.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target

Then: systemctl daemon-reload && systemctl enable --now deizzen-hostintel

## Logs

journalctl -u deizzen-hostintel -f

## Pre-deployment database backup gate

Every deployment runs `scripts/predeploy_backup.py` before `scripts/deploy.sh`
creates a release checkout, installs dependencies, switches `current`, or
restarts the service. The gate reads `DATABASE_PATH` and `BACKUP_DIR` from
`/opt/deizzen-hostintel/.env` (relative paths resolve under
`/opt/deizzen-hostintel`), makes a consistent copy with the SQLite online backup
API, checks `PRAGMA integrity_check`, and confirms the copy is readable and
non-empty. It records the UTC timestamp, backup path, size, SHA-256 checksum,
commit SHA and previous release in `backups/predeploy/latest.json` and a
per-backup `.json` sidecar. Any failure exits non-zero and stops deployment
before application changes.

Pre-deployment backups live in `/opt/deizzen-hostintel/backups/predeploy/`.
Retention keeps every pre-deployment backup younger than 30 days and always
keeps the newest 10. Only files named `predeploy_*.db` and their sidecars are
pruned; all other files in `backups/` are never touched. Override the policy with
`PREDEPLOY_BACKUP_KEEP` and `PREDEPLOY_BACKUP_RETENTION_DAYS` in `.env` if
needed.

The deployment account needs read access to the configured database and the
`.env` file, and write access only to `backups/predeploy`. Run updated
`scripts/vps_one_time_setup.sh` as root once, or apply the equivalent permission
changes: add the deploy user to the `hostintel` group, set `.env` to `0640`
hostintel:hostintel, and make `backups/predeploy` `0770` hostintel:hostintel.
The gate fails closed with a clear permission error if access is missing.

`scripts/verify_deploy.sh` re-verifies the latest pre-deployment backup record,
checksum and commit SHA after deployment. If verification fails,
`scripts/rollback.sh` switches `current` back to `/opt/deizzen-hostintel/previous-release`
and prints the matching backup path, checksum and previous release. To restore
the database only when needed, stop the service, copy the recorded backup over
the configured `DATABASE_PATH` (keep a copy of the current file), then run
`PRAGMA integrity_check` before restarting the service. Migrations in this
release are additive.

## Backup

Automatic backup command via /backup. Database file copied to backups/.

## Release layout and recovery

Github Actions deploys each commit into `/opt/deizzen-hostintel/releases` and
atomically points `/opt/deizzen-hostintel/current` at it. The deploy script
records the previous release in `/opt/deizzen-hostintel/previous-release` so a
failed post-deploy verification can be rolled back automatically.
