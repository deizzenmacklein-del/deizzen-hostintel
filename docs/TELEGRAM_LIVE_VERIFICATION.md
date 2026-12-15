# Live Telegram verification procedure

Status: **NOT RUN**. No bot token is configured in the agent environment.
The fake-Telegram tests are not a live test. Follow this procedure only with a
real bot token and a real Telegram account.

## 1. Prepare credentials (do not put secrets in the repository)

Set these values in the environment that runs the bot. Do not write them into a
file that is tracked by Git.

- `TELEGRAM_BOT_TOKEN` — token from BotFather.
- `PRIMARY_OWNER_ID` — Telegram user ID of the owner.
- `BACKUP_OWNER_ID` — optional second owner.
- `DATABASE_PATH` — a test database path, for example `/tmp/deizzen_live_test.db`.
- `PORT_ALLOWLIST` — keep the default allowlist. Do not add arbitrary ports.
- `DNSSEC_MAX_QUERIES`, `DNSSEC_TOTAL_TIMEOUT` — keep the defaults.

Start the bot with:

```
.venv/bin/python main.py
```

Use a private test bot and a test database. Do not point this test at the
production VPS.

## 2. Authorization checks

1. Send `/start` from a new account. Confirm the account is `PENDING` and is not
   allowed to scan.
2. From the owner account, approve the new account with `/approve <id>`.
3. Send `/scan example.com` from the new account. Confirm the scan runs.
4. Send `/approve` or `/backup` from the new account. Confirm `Unauthorized.`
5. Block the account with `/block <id>`. Confirm scans are refused.

Expected: approval, rejection, suspension, blocking and ownership checks work.

## 3. Host Scanner navigation

1. Send `/scan example.com`.
2. Confirm the summary shows `DATA: LIVE RESULT`, `DNS STATE`, `DNSSEC` and
   `POWERED BY DEIZZEN 001`.
3. Confirm TXT and PDF files arrive. Open both and confirm they contain
   `PART 2: DOMAIN & DNS INTELLIGENCE` and `DNSSEC STATUS`.
4. Press `📡 DNS & Domain`. Confirm resolver comparison and DNS state.
5. Press `🔏 DNSSEC`. Confirm status, reason, chain steps, denial proof (when
   present), query budget and the warning that the AD flag is resolver-reported.
6. Press `📊 Complete Report`. Confirm pagination with Prev/Next when the text is
   longer than one page.
7. Restart the bot. Press the same buttons again. Confirm the result is loaded
   from `scan_jobs.result_json` and is marked `CACHED INTELLIGENCE`.

## 4. Ports & Services

1. Send `/ports example.com 443,80,22`.
2. Confirm a `PORT_SCAN` job starts and completes.
3. Confirm the summary shows open ports, identified services and
   `OPEN, NOT IDENTIFIED` when a silent service exists.
4. Press `🔌 Ports & Services`. Confirm each port shows:
   transport, status, port hint, identified service, disclosed product/version,
   sanitized banner, evidence, TLS verification, latency, observation time and
   failure reason.
5. Send `/ports example.com 9999`. Confirm the port is rejected and is not
   probed.
6. Send `/ports 127.0.0.1 80`. Confirm the target is blocked (private address).
7. Confirm the TXT and PDF export contain `DETAILED EVIDENCE`.

## 5. Persistence, ownership and comparison

1. Run two `/scan` jobs for the same host. Confirm the registry shows one host,
   not a duplicate, and the history shows `UPDATED` or `REVERIFIED`.
2. From a second approved account, open the first account's scan from history.
   Confirm `Unauthorized: this scan belongs to another user.`
3. Run `/compare <job1> <job2>` as the owner. Confirm the output is marked
   `Data class: HISTORICAL RESULT` and shows DNS, DNSSEC, port and registration
   changes.
4. Confirm no cached result is returned as a new scan: every `/scan` creates a
   new job with new start and completion times.

## 6. Error and retry behavior

1. Stop the network for the bot process and run `/scan example.com`. Confirm the
   result says `LOOKUP FAILED OR TIMED OUT`, not `DNSSEC NOT ENABLED`.
2. Run `/ports <host>` for a host with only closed ports. Confirm no service is
   invented.
3. Send an invalid target, for example `/scan bad host`. Confirm a clear error
   and no registry row.
4. Confirm no token appears in logs, messages or exported files.

## 7. Cancellation

Cancellation is **not implemented** for `/scan` or `/ports` in this build. Do
not claim that a cancellation button works. A future phase can add a cancel
button with job state and cooperative DNSSEC cancellation.

## 8. Evidence to record

For each step, record:

- Telegram user ID and state.
- Job ID and scan type.
- Start and completion time shown by the bot.
- Whether the result came from a live check or from storage.
- File names of the TXT and PDF exports.
- Any error text.

Only after these steps pass can the build be called **READY FOR LIMITED LIVE
TESTING**.
