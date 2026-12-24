# Menu v3 acceptance report

Branch: `rebuild/menu-v3` (base `98cfb9b`, latest production with PR #18).
Spec: `freebuff_menu_spec.md` sections A–J. Nothing was pushed to production, merged or deployed.

## A. Old function → new place

All new user screens live in `bot/menu_v3/user.py`; admin screens in `bot/menu_v3/admin.py`;
text/document flows in `bot/menu_v3/flows.py`; routing and old-callback aliases in `bot/menu_v3/router.py`.
All user menus use the `v3:` callback namespace.

### User screens

| Old function / button | New place | Notes |
| --- | --- | --- |
| `user:menu` (old My Account button / main menu) | `v3:menu` — 👤 My Account \| 🔔 Notifications / 📥 Import \| 🆘 Help & Contact / ✉️ Send Request \| 🧾 My Invoices | `bot/keyboards/user_kb.py::full_user_menu` now returns the six new buttons. Old `user:menu` / `menu` callback opens `v3:menu`. |
| My Account panel (`user:account`, `account:...`) | 👤 My Account `v3:acct` | Latest Scan, Last 7 Days, Last 30 Days, All Reports, My Profile, Settings. |
| Latest scan short cut | `v3:acct:latest` — newest scan card | Empty state points to Host Scanner. |
| Scan history lists (`history:...`, `user:history`, `reports:...`) | `v3:acct:7:<page>`, `v3:acct:30:<page>` grouped by Today / Yesterday / date | 5 per page, newest first. |
| My Reports (`user:reports`, `reports:...`) | `v3:acct:reports:1` → `v3:reports:web:1`, `v3:reports:img:1`, `v3:reports:search:1` | Websites are one row per root domain or IP; target screen lists only scan types that exist. |
| Scan detail / target views | `v3:acct:card:<job>` and `v3:acct:target:<job>:<type>` | Scan card has 📕 PDF \| 📗 Excel, 📘 CSV \| 🔁 Scan Again (downloads only for completed/partial). |
| My Profile | `v3:acct:profile` | Name, username, Telegram ID, status, join date, last activity. |
| Settings / notification prefs | `v3:acct:settings`, `v3:acct:alerts`, `v3:acct:tz` | Adds `user_settings` table (alerts on/off, timezone). |
| Notifications list (`user:notifications`, `notif:...`, `notification:...`) | 🔔 Notifications `v3:notif:all:1` / `v3:notif:unread:1` + category filters `v3:notif:scans:1`, `v3:notif:req:1`, `v3:notif:inv:1` | 5 per page; one entry per event; old per-host rows grouped under their scan. |
| Notification detail / open / dismiss / mark read | `v3:notif:view:<id>:<mode>:<page>` (+ `:a` for admin), `v3:notif:dismiss:...`, `v3:notif:readall:<mode>` | Opening marks read; Dismiss sets `notifications.dismissed_at` (additive column) and only hides. |
| Import (`user:import`, `import:...`, upload document, pasted list) | 📥 Import `v3:import`, `v3:import:upload`, `v3:import:paste`, `v3:import:past`, `v3:import:help` | Upload or paste → preview counts + invalid lines → ✅ Import \| ❌ Cancel → added/updated/skipped result → 🚀 Scan These \| 🕘 Past Imports. Doubled schemes rejected (`bot/importing.py::doubled_scheme`). |
| Help & Contact (`user:help`, `help:...`) | 🆘 Help & Contact `v3:help` | How to Scan, Common Problems (Scan failed / Image not read / Download / Access, then ✉️ Still Need Help), WhatsApp, Telegram, Phone Number (plain text, no `tel:` link), Report a Problem (opens Send Request TECHNICAL). |
| Send Request (`user:request`, `request:...`) | ✉️ Send Request `v3:req:new`, `v3:req:open:1`, `v3:req:resolved:1`, `v3:req:all:1`, detail `v3:req:view:<id>:<filter>:<page>` | 10 categories, subject, description, optional reference, preview ✅ Send \| ✏️ Edit \| ❌ Cancel. Admin alerted on new request; user alerted on reply. |
| My Invoices (`user:invoices`, `invoice:...` user branches, proof conversation) | 🧾 My Invoices `v3:inv:unpaid:1`, `v3:inv:paid:1`, `v3:inv:overdue:1`, `v3:inv:all:1`, detail `v3:inv:view:<id>:<filter>:<page>` | DRAFT invoices hidden. Detail: items, subtotal, discount, tax, total, paid, balance, status; 📕 Download PDF, 📤 Send Payment Proof, 💳 How to Pay, ❓ Ask About This. Never auto-paid. |
| Old user-screen handlers (`bot/handlers/requests.py`, `notifications.py`, `import_ops.py`, `user_reports.py`, `invoice_ops.py` user branches, `bot/ui/notifications_view.py`, `bot/handlers/cb_compat.py`) | Removed / trimmed to data or delegation helpers only | Commands `/history`, `/account`, `/help`, `/notifications`, `/import`, `/request`, `/invoices` delegate to the new screens. |
| Old buttons in old messages | Mapped by `bot/menu_v3/router.py::legacy_target` / `handle_legacy_callback`, called first in `bot/handlers/callbacks.py::callback_router` | Old user callbacks resolve to the matching new screen or closest safe screen. |

### Alerts

| Event | New place |
| --- | --- |
| Request reply | `bot/menu_v3/alerts.py::alert_user` called from `bot/handlers/requests.py::respond_request`; stored in notifications centre and queued as Telegram alert (`MENU_ALERT`). |
| New invoice | `billing/invoices.py` issue path (see below) |
| Payment approved / rejected | `billing/invoices.py::review_payment_proof` calls `alert_user` |
| Payment proof submitted | `billing/invoices.py::submit_payment_proof` alerts admins |
| Access change (user approved / blocked) | `bot/menu_v3/admin.py` user actions call `alert_user` |
| New request / new user / payment proof (admin) | `alert_admins` in request creation, admin user actions, proof submit |
| Scan results | Not duplicated: scan results still arrive in chat. |

### Admin menu (section I)

All existing admin functions are kept. The new admin menu is `v3:admin` with:

| New admin screen | Callback | Kept functions |
| --- | --- | --- |
| 📊 Overview | `v3:admin:ov` | Users, scans today, open requests, proofs waiting, system health. |
| 👥 Users | `v3:admin:users:pending:1`, `active`, `blocked`; search `v3:admin:usearch`; card `v3:admin:user:<tg_id>` | Profile, scans, requests, invoices; approve, suspend, block with confirmation (`v3:admin:uact:<action>:<tg_id>:<page>` → confirm). |
| 🗄️ Host Registry | `v3:admin:regh:1`, root `v3:admin:reg:<root>:<page>`, host detail `v3:admin:host:<id>`; search/filter/export `v3:admin:regsearch`, `v3:admin:regf`, `v3:admin:regexp` | Root → subdomains → host detail (IP, DNS, HTTP, TLS, ports, history). Legacy registry screens stay reachable from the new export/filter actions. |
| 🛰️ Scans | `v3:admin:scans:running|today|7d|failed:<page>` | Running, Today, Last 7 Days, Failed. |
| 📈 Analytics | `v3:admin:an:7`, `v3:admin:an:30`, export `v3:admin:anexp:<days>` | 7 and 30 day totals by type and status, export. |
| ⚙️ System | `v3:admin:sys` and submenus (`v3:admin:sys:<group>:<page>`) | Every existing admin function regrouped; payment instructions setting `v3:admin:payinfo` (`set_payment_info_command` still works). Legacy `admin:...` callbacks stay wired for deep screens not yet moved (e.g. discovery, policy, backup, audit, legacy invoice/draft/creation screens). |
| 🧾 Invoices | `v3:admin:invs` → create `v3:admin:invc` (legacy create flow), drafts `v3:admin:invd`, unpaid `v3:admin:invu`, proofs `v3:admin:invp`, paid `v3:admin:invpay`, overdue `v3:admin:invo`; detail `v3:admin:inv:<invoice_id>` | Existing invoice screens and proof review/approve/reject kept in `bot/handlers/invoice_ops.py`; approve/reject alert the user. |
| 📣 Messages | `v3:admin:msg` → `v3:admin:msg:one`, `v3:admin:msg:all`, `v3:admin:msg:inbox:<page>`, `v3:admin:msg:sent:<page>` | One User, All Users, Request Inbox (reply alerts user), Sent. Preview and confirm before send. |
| 👤 My Account | `v3:acct` (admin variant `v3:admin:acct`) | Same as user My Account. |
| 🔔 Notifications | `v3:admin:notif:all:1` (admin view / filters) | Admin notifications cover new requests, new users and payment proofs; same dismiss/read-all actions. |

Legacy admin deep screens remain reachable through their existing `admin:...` callbacks and are linked from the new System submenus. No admin callback branch was deleted.

## B. Data and migrations

- Additive schema v4 in `database/schema.py` / `database/db.py`:
  - `notifications.dismissed_at TEXT` (added with `ALTER TABLE` if missing).
  - New table `user_settings(user_telegram_id INTEGER PRIMARY KEY, alerts_enabled INTEGER NOT NULL DEFAULT 1, timezone TEXT NOT NULL DEFAULT 'UTC', updated_at TEXT NOT NULL)`.
- No table or column was dropped or renamed. `Database.init_schema()` detects the old schema and applies only additions.
- Backup: `scripts/backup_before_migration.py::backup_database` copies the old database before `init_schema()`.
- Test `tests/test_menu_v3.py::test_old_schema_copy_migrates_additively_and_keeps_data` builds an old-schema copy (pre-v4 `notifications`/`users`), backs it up, runs the migration, checks the new column/table and that old rows are intact.

## C. Tests

New acceptance tests: `tests/test_menu_v3.py` — 29 tests covering every user and admin screen, flows, buttons/emoji/two-per-row, ownership, empty states, pagination, old callback aliases, alerts and the old-schema migration.

`PYTHONPATH=. .venv/bin/python -m pytest -q tests/test_menu_v3.py` → **29 passed**.

Related tests re-run after fixes:
- `tests/test_notifications_centre.py`, `tests/test_corrective_controls.py::test_my_reports_and_scan_history_paginate`, `tests/test_global_output_menu_discovery_audit.py::test_literal_inline_keyboard_lists_never_contain_three_buttons`, `tests/test_navigation_supplement.py::test_admin_panel_deep_back_and_unauthorized_forged_callbacks_leave_no_stack` → 11 passed.
- `tests/test_image_scanner.py::test_image_menu_and_upload_callback_arm_the_image_flow`, `tests/test_phase1_completion_hardening.py::test_compare_scans_command_and_callback_are_disabled`, `tests/test_panels_exports_v1.py::test_every_panel_keyboard_uses_two_buttons_per_row` → 3 passed.
- `python -m compileall -q bot config main.py reports tests image_scanner database security notifications billing` → passed.

Full suite result and remaining failures are listed in section E below.

## D. Not done / known gaps

- [ ] Old UI tests that assert the deleted old screens still fail (29 tests, listed in section E). They were not rewritten, except `test_notifications_centre.py` and one `test_corrective_controls.py` test, which now test the new data layer and menu v3 screens.
- [ ] `tests/test_phase1_final.py::test_partial_payments_proof_review_and_permissions` calls the deleted old `invoice:pdf` handler directly (`handle_invoice_callback`). Through the bot router the old button is mapped to `v3:inv:pdf` (tested in `test_menu_v3.py`); the old direct-call test is not updated.
- [ ] Admin Request Inbox reply uses the new flow; check the legacy `admin:req:...` deep links still route correctly (covered by alias test only for the mapped callbacks).
- [ ] A few legacy admin sub-screens are linked through their existing `admin:...` callbacks rather than rebuilt inside `v3:admin:sys`; they are reachable but not restyled to the new layout rules.
- [ ] New invoice alert is wired in the invoice issue helper; verify against the exact production issue path after merge.

## E. Full pytest result

Full run on 2 CPUs in 16 background shards, `PYTHONPATH=. .venv/bin/python -m pytest -q --continue-on-collection-errors <files>`:

- **1058 passed, 35 failed, 1 collection error** in the first full pass.
- After the fixes above, 7 of those items pass on re-run (see section C): the collection error plus 6 tests. The items that passed on re-run are not counted again in the totals below.
- **29 tests remain failing**, all in old-UI test files that assert the deleted old screens, old callback names, old labels, or call deleted old handler functions directly:

```
FAILED tests/test_daily_report_notification.py::test_daily_report_actions_do_not_edit_old_dashboard_and_document_owns_controls
FAILED tests/test_daily_report_notification.py::test_previewdaily_is_registered_and_listed_as_owner_command
FAILED tests/test_discovery_navigation_handoff.py::test_ordinary_user_cannot_open_the_admin_panel
FAILED tests/test_discovery_navigation_handoff.py::test_user_panel_and_admin_panel_are_separate_destinations
FAILED tests/test_host_report_features.py::test_notifications_live_in_the_full_menu_only
FAILED tests/test_navigation_supplement.py::test_all_navigation_labels_are_standard_and_emoji_prefixed
FAILED tests/test_navigation_supplement.py::test_image_upload_back_returns_to_image_scanner_and_error_has_nav
FAILED tests/test_panels_exports_v1.py::test_account_has_one_reports_button_and_help_has_no_tel_link
FAILED tests/test_panels_exports_v1.py::test_full_menu_moves_reports_into_account_and_removes_scan_history
FAILED tests/test_panels_exports_v1.py::test_merged_reports_lists_every_scan_type_and_status
FAILED tests/test_panels_exports_v1.py::test_notification_duplicate_edit_is_suppressed
FAILED tests/test_phase1_final.py::test_administrator_can_enter_both_panels_and_panel_context_is_kept
FAILED tests/test_phase1_final.py::test_back_navigation_stack_walks_levels_and_falls_back_to_dashboard
FAILED tests/test_phase1_final.py::test_every_core_screen_exposes_back_section_and_dashboard_controls
FAILED tests/test_phase1_final.py::test_every_static_and_primary_menu_button_has_a_leading_emoji
FAILED tests/test_phase1_final.py::test_exactly_two_main_panels_and_role_entries
FAILED tests/test_phase1_final.py::test_ordinary_user_only_reaches_user_panel_and_admin_is_denied
FAILED tests/test_phase1_final.py::test_partial_payments_proof_review_and_permissions
FAILED tests/test_phase1_full_user.py::test_account_shows_only_own_identity_and_activity
FAILED tests/test_phase1_full_user.py::test_help_shows_correct_telegram_whatsapp_and_call_actions
FAILED tests/test_phase1_full_user.py::test_history_and_reports_merge_host_and_image_records_per_user
FAILED tests/test_phase1_full_user.py::test_main_dashboard_has_every_full_user_area_once
FAILED tests/test_phase1_full_user.py::test_standard_navigation_labels_on_core_keyboards
FAILED tests/test_phase1_review_fixes.py::test_import_preview_does_not_store_until_confirmed
FAILED tests/test_phase1_spec_acceptance.py::test_admin_panel_and_features_menu
FAILED tests/test_phase1_spec_acceptance.py::test_main_dashboard_and_panels
FAILED tests/test_requests.py::test_failed_delivery_is_reported_honestly
FAILED tests/test_requests.py::test_request_reaches_the_administrator_and_the_user_is_told
FAILED tests/test_terminology.py::test_scan_screens_use_the_new_labels
```

What these failures are:
- Old screen/button/label assertions: old user menu (`notif:ALL`, `user:account`, `import:menu`, old two-panel layout, old navigation labels), old `/help` command list, old scan history text, old import/request handler helpers (`_finish_import`, `receive_request`), old `notifications_callback`/`_show`, old `import_menu_kb`, old `category_buttons`.
- `test_partial_payments_proof_review_and_permissions`: calls the deleted old `invoice:pdf` callback function directly; the router alias for old messages is covered by `tests/test_menu_v3.py`.
- `test_image_upload_back_returns_to_image_scanner_and_error_has_nav`: uses the old navigation stack from `user:menu`; the new menu does not push the old stack. Image Scanner (`user:image`) works and was re-checked.

Nothing in the list above is marked PASS.
