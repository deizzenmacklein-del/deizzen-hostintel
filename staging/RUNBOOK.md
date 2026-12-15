DEIZZEN HOSTINTEL staging runbook

This file uses the real env var names read by the application.
Replace each placeholder with staging values before starting.

Purpose
Use a separate staging instance to verify configuration validation, database
initialization, startup/shutdown, scheduler lifecycle, backup/restore, recovery
prerequisites, notification behavior, and cancellation helpers.

Isolation requirements
- Separate database file from production.
- Separate backup directory from production.
- Separate log directory from production.
- Separate recovery-key file from production.
- Placeholder non-secret values unless real staging tokens and IDs are supplied.
- Never copy production DATABASE_PATH, BACKUP_DIR, LOG_DIR, or RECOVERY_KEY_FILE
  into staging.

Minimal working staging session
These commands assume the project folder is the current directory and use the
local virtual environment.

1. Create isolated staging paths
   export STAGE_HOME="$(pwd)/staging_test/instance1"
   export TELEGRAM_BOT_TOKEN="123456:STAGING_TOKEN_PLACEHOLDER"
   export PRIMARY_OWNER_ID="1001"
   export BACKUP_OWNER_ID="2002"
   export DATABASE_PATH="$STAGE_HOME/data/staging.db"
   export BACKUP_DIR="$STAGE_HOME/backups"
   export LOG_DIR="$STAGE_HOME/logs"
   export RECOVERY_KEY_FILE="$STAGE_HOME/data/recovery.key"
   export TIMEZONE="UTC"
   export DEPLOYMENT_MODE="polling"
   export LOG_LEVEL="INFO"
   export RECOVERY_CODE=""

   mkdir -p "$STAGE_HOME/data" "$STAGE_HOME/backups" "$STAGE_HOME/logs"

2. Validate configuration
   bash -lc 'source .venv/bin/activate && PYTHONPATH=. python -c "from config.settings import Config; print(Config.validate())"'

   With placeholder values, this should return an empty list.

3. Initialize the database
   bash -lc 'source .venv/bin/activate && PYTHONPATH=. python -c "import asyncio; from database.db import get_db; asyncio.run((get_db()))"'

   This creates the database file, schema, and the default configuration rows.

4. Start the application
   When real staging credentials are available, run:
   bash -lc 'source .venv/bin/activate && PYTHONPATH=. python main.py'

   Without a real bot token, do not connect this instance to Telegram. Use the
   same session only for local checks that do not require a live bot.

5. Stop the application
   Stop with SIGTERM or Ctrl-C. The application shuts down the scheduler and
   closes the database in post_shutdown.

What can be verified without a real bot token
- Config.validate behavior for missing token and owner.
- Webhook configuration rejects token in URL.
- Database path, schema init, and basic inserts.
- Backup creation of an existing database file to the staging backup directory.
- Backup verify on the staging copy.
- Notification queue persistence when bot is None.
- Recovery code verification and recovery-state behavior using tests, not live bot.
- Scheduler start and stop in tests.

What needs real staging credentials
- A real staging bot token from @BotFather.
- A real staging PRIMARY_OWNER_ID Telegram numeric ID.
- A real staging BACKUP_OWNER_ID Telegram numeric ID, if backup owner testing is needed.
- A real RECOVERY_CODE for recovery takeover testing.

How to supply those credentials securely
- Do not paste real tokens, owner IDs, or recovery codes into ordinary chat or
  source control.
- Use the project's secret/password channel if available.
- Use the operating system environment on the staging server, loaded from a
  restricted .env file, not committed to Git.
- Keep staging values separate from production values.
- After verifying staging, clear or rotate any staging recovery code used.

Post-verification cleanup
- Remove the staging database, backups, logs, and recovery key if they are only
  for a temporary run.
- Confirm no production DATABASE_PATH, BACKUP_DIR, LOG_DIR, or RECOVERY_KEY_FILE
  touch was made.

Commands recap with real env var names
Validation:
  bash -lc 'source .venv/bin/activate && PYTHONPATH=. python -c "from config.settings import Config; print(Config.validate())"'

Database init:
  bash -lc 'source .venv/bin/activate && PYTHONPATH=. python -c "import asyncio; from database.db import get_db; asyncio.run((get_db()))"'

Full test suite:
  bash -lc 'source .venv/bin/activate && PYTHONPATH=. pytest tests/ -q --tb=line'

Local-only checks should use the staging env vars above, not production values.
