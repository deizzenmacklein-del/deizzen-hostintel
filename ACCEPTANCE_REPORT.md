# DEIZZEN HOSTINTEL — Acceptance Report (fix/panels-exports-v1)

Base: production commit `7b79adb`. Branch: `fix/panels-exports-v1` (not pushed to production, no deploy label, not merged/deployed).

## 1. Items 1–7

| # | Item | Status | Root cause | Files changed | Test evidence |
|---|------|--------|------------|---------------|---------------|
| 1 | Two-button keyboard rows in User and Admin panels | PASS | Rows were hand-built in many shapes (`[2,1,2]`, single-button rows in the middle). | `bot/keyboards/layout.py` (new), `bot/keyboards/user_kb.py`, `admin_kb.py`, `scan_nav_kb.py`, `image_kb.py`, `bot/ui/notifications_view.py`, `bot/handlers/callbacks.py` (`_two_per_row`), `registry_views.py` | `test_panels_exports_v1.py::test_every_panel_keyboard_uses_two_buttons_per_row`; `test_global_output_menu_discovery_audit.py` AST audit (no literal 3+ rows); updated `test_image_scanner_regressions.py` shape checks |
| 2 | Merge My Reports and Scan History | PASS | Two separate screens; history listed only subset and reports only COMPLETED/PARTIAL. | `bot/handlers/user_reports.py` (new), `bot/handlers/callbacks.py`, `bot/handlers/basic_ops.py`, `bot/handlers/text_router.py`, `bot/keyboards/user_kb.py`, `admin_kb.py`, `main.py` (`/reports`, `/history`) | `test_panels_exports_v1.py::test_merged_reports_lists_every_scan_type_and_status`, keyboard/menu tests; `test_phase1_final.py`; `test_phase1_spec_acceptance.py` |
| 3 | Notifications: working buttons, consistent screen, dedupe, refs, policy settings | PASS | Dead `notif:MENU` branch in callbacks; category panel sent MENU; duplicate edit error re-sent message; events lacked `ref_type`/`ref_id`; discovery dedupe keyed by domain+checked; policies only stored, not enforced. | `notifications/centre.py`, `notifications/notification_queue.py`, `bot/ui/notifications_view.py`, `bot/handlers/notifications.py`, `callbacks.py`, `discover_ops.py`, `requests.py` | `test_panels_exports_v1.py::test_notification_policy_refs_and_discovery_job_dedupe`, `test_notification_duplicate_edit_is_suppressed`; `test_notifications_centre.py`; `test_notifications.py`; `test_daily_report_notification.py` |
| 4 | Submenu and back-navigation correctness | PASS | Account had two report/history buttons; Help exposed `tel:` URL; registry screens lacked standard Back/Back to Submenu/Section/Dashboard controls. | `callbacks.py`, `registry_views.py`, `main.py`, `bot/keyboards/user_kb.py`, `admin_kb.py` | `test_navigation_supplement.py`; `test_phase1_full_user.py` (account/help); `test_phase1_final.py` navigation stack |
| 5 | Registry/database audit and migration fixes | PASS | Hosts not normalised (case/trailing dot/scheme); no registry↔scan links or new host metadata columns; missing indexes; old schema copy could fail on new-column indexes. | `registry/registry.py`, `database/schema.py`, `database/db.py`, `bot/handlers/registry_views.py`, `callbacks.py`, `scan_run.py`, `ports_ops.py`, `scripts/backup_before_migration.py` | `test_registry.py`; `test_registry_views.py`; `test_panels_exports_v1.py::test_registry_normalises_hosts_links_scans_and_filters`, `test_additive_migration_upgrades_old_schema_copy`; `test_corrective_controls.py::test_registry_keeps_the_first_submitter_and_migration_is_safe` |
| 6 | Shared 23-column host table for Excel/CSV/PDF model | PASS | Excel had multiple inventory/filter layouts; CSV had sectioned layout; PDF model had separate registry columns. | `reports/host_table.py` (new), `reports/xlsx_report.py`, `reports/csv_report.py`, `reports/report_model.py` | `test_panels_exports_v1.py::test_canonical_host_table_columns_rows_and_exports`; `tests/test_xlsx_host_inventory.py`; `test_final_release_standard.py`; `test_phase1_final.py`; `test_production_defect_corrections.py` |
| 7 | PDF emoji display | PASS | Unsupported glyphs were silently dropped; geometric symbols were missing from the subset font. | `reports/pdf_report.py` | `test_panels_exports_v1.py::test_every_report_emoji_renders_in_pdf`; `test_pdf_report.py` (all emoji glyph audit); sample PDF contains embedded NotoEmoji font |

## 2. Canonical host table

Columns, in order (23):
`No. | Host | Parent domain | Record type | IP addresses | DNS status | A/AAAA | CNAME | MX | NS | TXT | HTTP | HTTPS | Server | Technology | CDN | TLS issuer | TLS expiry | Open ports | Subdomain count | Classification | Verification | Last scan`

- One numbered row per root host and each subdomain; missing value `-`; multiple values `; `.
- Excel first sheet is `Hosts`; bold header, frozen header row, auto-filter, wrapped cells, readable column widths, no merged cells; optional detail sheets are keyed by Host; `Metadata` is last.
- CSV is one plain table with the same header, UTF-8 BOM and CRLF; formula injection is neutralized (leading `'`).
- `host_report_model` exposes `host_table` built by `build_host_table`, so PDF/Excel/CSV data agree.

## 3. Samples (same scan: `SCAN-ACCEPT-001`, host `sample.example`, 4 host rows)

- [PDF](acceptance_samples/scan_sample.pdf) — 57,885 bytes, embedded NotoEmoji font
- [Excel](acceptance_samples/scan_sample.xlsx) — 6,052 bytes; sheets `Hosts`, `DNS Records`, `TLS Certificate`, `Metadata`
- [CSV](acceptance_samples/scan_sample.csv) — 1,043 bytes; UTF-8 BOM, 23 columns, 4 data rows
- [Scan JSON](acceptance_samples/scan_sample.json)
- Generator: `scripts/generate_acceptance_samples.py`

Validate with:
```
PYTHONPATH=. .venv/bin/python scripts/generate_acceptance_samples.py
```

## 4. Migration, backup and rollback

### Backup step (before deploying code that starts the migration)
```
python scripts/backup_before_migration.py /path/to/data/hostintel.db backups/
```
The script uses SQLite's online backup API, checks `PRAGMA integrity_check`, and never overwrites an existing backup.

### Migration (automatic on startup, additive and idempotent)
`Database.init_schema()` records version 3 (`registry_links_indexes_and_scan_columns`) and:
1. Adds missing registry columns (`last_scan_id`, `last_scan_type`, `last_scan_at`, `classification`, `https_status`, `subdomain_count`, plus older base columns for very old copies) with `ALTER TABLE ... ADD COLUMN` only when absent.
2. Creates `registry_scan_links` and indexes (`idx_registry_status`, `idx_registry_updated`, `idx_registry_ip`, `idx_registry_history_number`, `idx_scan_jobs_user_created`, `idx_scan_jobs_target`, `idx_host_scan_results_job`, `idx_discovered_hosts_session`, `idx_discovered_hosts_host`, `idx_sni_results_job`, `idx_websocket_results_job`, `idx_registry_last_scan`).
3. Normalises unique host case variants to lower-case and backfills `registry_scan_links` from existing `last_scan_id` rows with `INSERT OR IGNORE`.
4. Merges case-duplicate registry hosts safely: keeps the earliest registry number, fills missing fields from duplicates, moves every `registry_history` and `registry_scan_links` row to the canonical number (deduplicating identical scan links), preserves old host spellings and table references in `source_aliases`/other `registry_number` tables, writes auditable `MERGED` history rows, then removes the duplicate entry row. `registry.audit_registry_consistency()` verifies no duplicates remain.

Tested twice against an old-schema copy in `tests/test_panels_exports_v1.py` and the minimal old table in `tests/test_corrective_controls.py`.

### Rollback
1. Stop the bot process.
2. Copy the pre-migration backup over the live database: `cp <backup-file> /path/to/data/hostintel.db`.
3. Start the previous build. No down-migration SQL is needed because the schema change is additive; restoring the backup fully rolls back both schema and data.

## 5. Follow-up fixes (same PR)

| # | Defect | Fix and test |
|---|--------|--------------|
| 1 | Subdomain rows inherited root DNS data | `reports/host_table.py` `_dns_block(container)` now reads only the candidate's own `dns`/`dns_records`; missing values export `-`. Test: `test_panels_exports_v1.py::test_subdomain_rows_never_inherit_root_dns_records` plus per-candidate assertions in the canonical workbook tests. |
| 2 | Sample `www.sample.example` had `http_status: 200` but exported `Not Tested` | `reports/xlsx_report.py::_candidate_scheme_status` now falls back to top-level candidate `http_status`/`https_status` after own `http` attempts/evidence. Regenerated sample CSV now shows `200 OK`. Tests: `test_xlsx_host_inventory.py::test_candidate_top_level_http_status_is_exported`, `test_acceptance_sample_fixes_www_http_and_nxdomain_classification`. |
| 3 | Confirmed NXDOMAIN rows exported `INCONCLUSIVE` | `bot/ui/discovery_view.py::candidate_category` treats `status=REJECTED` with confirmed NXDOMAIN as rejected; `_host_inventory_records` forces classification `REJECTED` for rejected rows. Timeouts/SERVFAIL/interrupted/skipped HTTP remain `UNVERIFIED`. Counts checked against PDF executive summary, Excel `Hosts` rows and CSV rows: sample 4 discovered = 2 verified + 1 unverified + 1 rejected. |
| 4 | Case-duplicate registry hosts only reported | `database/db.py::_merge_registry_case_duplicates` runs inside `init_schema()`; old-schema copy test covers merge, field preservation, history/alias/link retention, idempotent second run and clean audit. |
| 5 | `tests/test_xlsx_host_inventory.py` 12→8 functions | Restored all 12 original functions plus 2 new regression tests (14 functions total). Removed coverage listed below. |

### Removed coverage restored in `tests/test_xlsx_host_inventory.py`

- Missing direct functions: `test_timeout_is_unverified_never_rejected`, `test_servfail_is_unverified_never_rejected`, `test_interrupted_scan_is_unverified_even_with_nxdomain_evidence`, `test_skipped_http_stage_is_unverified_not_rejected`, `test_inventory_counts_reject_mismatched_priority_and_unknown_states` (the timeout/SERVFAIL/interrupted/skipped cases had been merged into one weak parametrized check that accepted `REJECTED`).
- Reduced assertions restored: partial Pinnovatech counts and per-host column values/formatting; mixed-scan column distribution and rejected-host count; dead-scan single-row REJECTED classification; root-resolves/all-subdomains-NXDOMAIN counts and rejected rows; PDF/Excel/CSV count reconciliation (including PDF executive summary capture); formula injection and control-character neutralization across workbook sheets and CSV.
- Old assertions that no longer apply under the canonical model were adapted: `PARTIAL` Pinnovatech root without independent public-resolver NXDOMAIN comparison stays `INCONCLUSIVE`/`UNVERIFIED` (25 unverified, 0 rejected), and candidate HTTP/HTTPS values come only from that host's own evidence.

## 6. Final test run

Command (full suite, split into 12 shards on the 2-core runner because a single sequential run exceeds the command time limit):

```
pytest -q tests
```

Result after the follow-up fixes: **1075 passed, 1 skipped, 0 failed** across all 12 shards (every shard exited 0; the skipped test is the existing optional-environment skip in shard 4). Shard counts: 76, 70, 119, 95, 125 passed + 1 skipped, 143, 62, 62, 84, 88, 79, 72.

Earlier during verification, five failures came from old tests that asserted the removed layouts/labels; those tests were updated to assert the new canonical model and the affected tests were rerun green. The final full-suite shard run above was made after all source and test changes and had 0 failures.
