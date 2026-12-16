# Post-deployment live smoke-test checklist

Use a designated approved Telegram test account and the configured
`TELEGRAM_BOT_TOKEN`, `PRIMARY_OWNER_ID` and `BACKUP_OWNER_ID`. Never paste
credentials into chat or commit them. Do not send broadcasts, invoices or bulk
notifications.

Run the safe read-only reporter from the runner:

```bash
python3 scripts/live_smoke.py
```

It checks Telegram `getMe`, checks the expected bot username
`@deizzen_hostintel_bot`, and reports all checks that need live user or VPS
access as **BLOCKED**, not as passed.

## Checklist and manual steps

1. **getMe authentication** — run `python3 scripts/live_smoke.py`. Expected:
   `ok=true`, `is_bot=true`.
2. **Bot identity** — reporter checks username `@deizzen_hostintel_bot`. Display
   name may be shortened by Telegram; username is authoritative.
3. **`/start` works** — from the designated test account, open
   `https://t.me/deizzen_hostintel_bot` and send `/start`. Confirm a welcome
   reply with `DEIZZEN SYSTEM ONLINE` or a clear account-state message.
4. **Primary owner recognized** — from the primary owner account send `/start`.
   Confirm the Admin Panel entry appears. Do not approve, block, invoice or
   broadcast anything.
5. **Backup owner recognized** — from the backup owner account send `/start`.
   Confirm the expected owner/backup-owner access behavior.
6. **User Panel loads** — from an ordinary approved or pending test account send
   `/start`. Confirm the User Panel text and buttons load without errors.
7. **Authorized Admin Panel access works** — from the primary owner account open
   the Admin Panel. Confirm the dashboard loads.
8. **Unauthorized access denied** — from a non-owner test account try an
   admin-only action such as `/approve`. Confirm the bot refuses access and does
   not perform the action.
9. **Database connectivity** — on the VPS run a read-only check:

   ```bash
   sudo -u hostintel bash -lc 'cd /opt/deizzen-hostintel/current && ../.venv/bin/python - <<"PY"
   import sqlite3
   from config.settings import Config
   uri = "file:" + Config.DATABASE_PATH + "?mode=ro"
   conn = sqlite3.connect(uri, uri=True)
   print(conn.execute("PRAGMA integrity_check").fetchone())
   print(conn.execute("SELECT COUNT(*) FROM users").fetchone())
   conn.close()
   PY'
   ```

10. **Worker starts and processes a safe test job** — inspect
    `sudo journalctl -u deizzen-hostintel --since "10 min ago" --no-pager` for
    `Scheduler started` and no loop errors. Use a safe test host scan
    (`/scan example.com`) from the test account only if approved, and confirm it
    completes without sending bulk messages.
11. **Scheduler starts exactly once** — on the VPS confirm one main process:

    ```bash
    systemctl show -p MainPID --value deizzen-hostintel
    pgrep -af 'python.*main.py'
    sudo journalctl -u deizzen-hostintel --since "10 min ago" --no-pager | grep -c 'Scheduler started'
    ```

    Expect one active process and one scheduler start for the current service
    start. The scheduler is an in-process singleton (`start_scheduler`).

12. **Safe scheduled test job executes** — use a temporary test database or
    staging instance to schedule a report/job; do not create production
    broadcast jobs or extra scheduled reports on live data. In staging verify a
    due scheduled report runs once and records a result. On production only
    observe existing scheduler loop logs without modifying schedules.

13. **Restart does not cause duplicate polling** — only after confirming no
    manual process is running, restart through systemd once and verify one
    process and one poller: `sudo systemctl restart deizzen-hostintel`, then
    repeat step 11. Do not run a second local `main.py` with the production
    token; Telegram polling conflicts if two instances poll.

14. **Logs contain no exposed credentials** — check the journal for token-like
    patterns without printing matches:

    ```bash
    sudo journalctl -u deizzen-hostintel --since "30 min ago" --no-pager \
      | grep -cE '[0-9]{8,10}:[A-Za-z0-9_-]{30,}'
    ```

    Expected count: `0`. Also confirm no bot token appears in commits or tracked
    files.
