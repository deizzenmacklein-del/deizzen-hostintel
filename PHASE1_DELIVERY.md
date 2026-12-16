# DEIZZEN HOSTINTEL — Phase 1 Delivery Notes

⚡ POWERED BY DEIZEN 001

## Implemented in Phase 1

- **Main Dashboard / panels**: `/start` shows DEIZZEN HOSTINTEL branding, identity,
  account status, and two panels (User Panel and Admin Panel). Both panels are visible
  to every user; Admin Panel access is checked on the server and denied with:
  `Administrators only. You do not have permission to access this section.`
- **User Panel**: exactly four primary tools in order — Image Scanner, Host Scanner,
  Subdomain Discovery, WebSocket Tester — plus one secondary **Menu** with My Reports,
  Scan History, My Account, Notifications, Import, Help & Contact, Send Request and
  My Invoices. Compare Scans is removed from user-facing navigation.
- **Admin Panel**: Message Users, Invoice Management, and a **Features** menu with six
  sections: System Overview, Users & Access, Source Registry, Scan & Operations,
  Reporting & Analytics, System Administration.
- **Message Users**: individual picker, selected-recipient picker/search, all eligible,
  by account status, by user group, confirmation with intended/excluded counts and
  reasons, message preview, text and photo/document broadcast batches with preview,
  recipient delivery results, failed delivery inspection/retry, and saved templates.
  Blocked/suspended users are excluded. `DELIVERED` means Telegram accepted the message.
- **Invoice Management**: real dashboard metrics, status filters (draft, unpaid,
  partially paid, paid, overdue, cancelled), payment records, invoice history, draft-only
  editing with audit events, payment instructions on invoice documents, send to customer
  (branded PDF plus notification), and existing PDF/payment/proof workflows. Issued
  invoices keep their history.
- **System Overview**: real runtime/host/git/database metrics, CPU/memory/storage/network
  with honest `UNAVAILABLE` states, service health, events, alerts (resolve action), and
  activity summary.
- **Users & Access**: pending, approved, rejected, blocked, suspended and all users;
  profile view; individual approve/reject/block/suspend with stored reasons, reject with
  reason, unblock/unsuspend/restore, suspension start and expiry with extend suspension;
  multi-select, select current page, select all matching, clear selection, bulk
  confirm/execute; administrators add, role change, change permissions, revoke, access
  permissions view, user activity; audit records for changes.
- **Source Registry**: central registry views (domains, hostnames/URLs, subdomains,
  IPv4/IPv6, imported, discovered, verified, unverified, rejected), detail screen with
  stored TLS findings, associated subdomains, related scans and related reports,
  search, sort, duplicate detection with merge/dismiss, and verification refresh.
- **Scan & Operations**: scan dashboards and lists by status, detail, admin cancel/retry,
  bulk operation parent/items, worker status, and operation failures. Existing scan
  engine and cancellation behaviour preserved.
- **Reporting & Analytics**: metrics by date range, analytics, scan/user/source
  statistics, report archive with re-export, report generation and export management,
  genuine XLSX/PDF/TXT/CSV exports, image evidence gallery/detail/preview, report
  templates, and scheduled reports (create/toggle).
- **System Administration**: validated general configuration, security policies,
  provider integrations (IPinfo, AbuseIPDB, Shodan, VirusTotal, SecurityTrails; env-only
  credentials, never displayed), notification management (announcements, admin notices,
  user policies, delivery history/retry, templates), audit log search/filter/paging,
  database info, backups create/verify/download and protected primary-owner restore,
  data retention preview/run with financial/audit protections, maintenance tools, and
  application information.
- **Emoji system**: DB-backed `emoji_mappings` and change history with 23 categories,
  safe defaults/fallbacks, search/filter, add/edit label/description/emoji, enable/
  disable, preview, validation, restore defaults, and history. Located at System
  Administration → General Configuration → Emoji Management.
- **Database**: additive tables/columns and `schema_migrations` v1 only; existing tables,
  records and scanner functionality preserved.
- **Image evidence**: private local storage for uploaded images with metadata linking,
  size limit, 0600/0700 permissions, listing/stats/cleanup helpers.
- **Import**: preview shows total submitted, accepted, rejected, invalid and duplicate
  counts with sample values and rejection reasons; nothing is stored until the user
  confirms. Confirm stores the import record and item-level results.
- **Emoji registry**: adding a mapping rejects an existing key instead of silently
  overwriting it; edits use the mapping detail screen.
- **Security**: server-side admin identity/status/role/permission checks for new
  callbacks and text prompts, primary-owner protection, protected backup restore,
  audit logging, and no secrets in messages/logs.

## Environment variables

All existing variables remain valid. New/updated optional variables:

- `EVIDENCE_DIR` (default `data/evidence`) — private image evidence directory.
- `CONTACT_USERNAME` (default `@deizzen`).
- `CONTACT_PHONE` (default `011 448 9522`).
- `CONTACT_WHATSAPP` (default `011 44895 22`, existing project number).
- `CONTACT_WHATSAPP_USERNAME` (default `@deizzen001`).
- Provider keys remain environment-only: `IPINFO_TOKEN`, `ABUSEIPDB_KEY`,
  `SHODAN_KEY`, `VIRUSTOTAL_KEY`, `SECURITYTRAILS_KEY`.
- Existing `TELEGRAM_BOT_TOKEN`, `PRIMARY_OWNER_ID`, `BACKUP_OWNER_ID`,
  `DATABASE_PATH`, `BACKUP_DIR`, `TIMEZONE` and scan/retention settings are unchanged.

## Testing and checks

- `.venv/bin/python -m pytest -q tests` — 804 passed, 1 skipped.
- Added `tests/test_phase1_spec_acceptance.py` covering panel structure and denial text,
  Admin Features menu, all new admin screens opening, emoji edit/validation/fallback/
  restore, user bulk approval/audit, broadcast exclusion and delivery records, protected
  backup/retention behavior, draft invoice editing, XLSX generation, and request
  persistence.
- Old tests updated only where Phase 1 explicitly superseded them (two-panel visibility,
  denial wording, secondary Menu placement, admin Features callback, emoji registry
  defaults).

## Deployment

1. Back up the existing SQLite database before deploying.
2. Install dependencies from the lockfile (`.venv`).
3. Set environment variables above (never commit real tokens/keys).
4. Start the bot with the existing entry point (`python main.py`).
5. Startup runs additive schema setup, seeds emoji/default admin records, and keeps
   all existing tables/records.
6. Existing polling/webhook deployment modes are unchanged.

## Rollback

1. Stop the bot.
2. Restore the pre-deployment database backup or use System Administration →
   Backup & Recovery (primary owner, verified backup, automatic safety backup).
3. Check out the previous commit/artifact.
4. Restart the bot.

## Known limitations / not verified live

- Live Telegram verification (real bot token and account, all 28 listed flows) was not
  performed in this environment; only automated tests with simulated Telegram objects
  were run.
- Provider network connectivity was not tested against live provider APIs.
- Backup restoration was not executed against production data; restore protection and
  authorization checks were tested.
- Report generation scheduling stores and toggles schedules; no separate external cron
  worker was live-tested.
- Multi-recipient broadcast batches support text, photo and document messages. Stored
  report files are sent to one user through the existing single-recipient message flow,
  not as a multi-recipient batch attachment.
- Report generation workflow selects stored scans/images and exports supported formats;
  a separate interactive section-order editor is not implemented beyond the report
  template options (layout, tables, references, captions, timestamps, evidence images)
  and the pre-generation options are scan selection plus format, not a multi-step preview.
- Source Registry TLS findings come from stored scan result fields; when a scan did not
  store TLS fields the screen says so instead of showing an inferred value.
