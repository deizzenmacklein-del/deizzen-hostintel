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

## Backup

Automatic backup command via /backup. Database file copied to backups/.

## Release layout and recovery

Github Actions deploys each commit into `/opt/deizzen-hostintel/releases` and
atomically points `/opt/deizzen-hostintel/current` at it. The deploy script
records the previous release in `/opt/deizzen-hostintel/previous-release` so a
failed post-deploy verification can be rolled back automatically.
