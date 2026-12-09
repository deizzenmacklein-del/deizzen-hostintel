# Setup for a VPS deployment (polling or webhook)

This folder holds a ready-to-run staging setup that is isolated from production.
Use it to verify configuration, startup, shutdown, backups and recovery
behaviour before going live.

## Files

- `RUNBOOK.md`: the step-by-step staging runbook.

## Isolation rules

Use these staging paths. Never point staging at production values.

- Database: `staging_test/instance1/data/staging.db`
- Backups: `staging_test/instance1/backups`
- Logs: `staging_test/instance1/logs`
- Recovery key: `staging_test/instance1/data/recovery.key`

A staging token is only a placeholder, for example
`123456:STAGING_TOKEN_PLACEHOLDER`. It cannot reach the Telegram API.

## Minimum settings to set in a staging `.env`

```bash
TELEGRAM_BOT_TOKEN=123456:STAGING_TOKEN_PLACEHOLDER
PRIMARY_OWNER_ID=1001
BACKUP_OWNER_ID=2002
CONTACT_USERNAME=@YOUR_TELEGRAM_USERNAME
DEPLOYMENT_MODE=polling
DATABASE_PATH=staging_test/instance1/data/staging.db
BACKUP_DIR=staging_test/instance1/backups
LOG_DIR=staging_test/instance1/logs
RECOVERY_KEY_FILE=staging_test/instance1/data/recovery.key
RECOVERY_CODE=
TIMEZONE=UTC
LOG_LEVEL=INFO
```

`RECOVERY_CODE` stays empty on first use, so the app starts without a recovery
code. Set it before you test a recovery takeover.

## Before you start

1. Create the folders:

   ```bash
   mkdir -p staging_test/instance1/data staging_test/instance1/backups staging_test/instance1/logs
   ```

2. Keep the staging database separate from production. Do not copy
   `data/hostintel.db`, `backups/` or `logs/` into the staging folder.

## Safety

- Never commit `.env`, `recovery.key`, `data/`, `backups/` or `logs/`.
- Do not reuse a production token on staging.
- Stop the staging instance before you change `RECOVERY_CODE`.
