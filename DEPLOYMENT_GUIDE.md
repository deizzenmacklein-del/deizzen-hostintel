# Deployment Guide

## VPS requirements

- Ubuntu 22.04+ recommended
- Python 3.11+
- 1 GB RAM minimum, 2 GB recommended
- systemd

## Installation

1. Clone repo to /opt/deizzen-hostintel
2. python3 -m venv .venv
3. .venv/bin/pip install -r requirements.txt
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
