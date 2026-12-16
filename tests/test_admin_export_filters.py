"""Admin exports preserve active search, status and date-range filters."""
import io
import zipfile
from datetime import datetime, timedelta, timezone

import pytest

from bot.handlers import (
    invoice_admin, operations_ops, reporting_ops, source_registry,
    system_admin, users_access,
)
from bot.handlers.admin_router import route_admin
from database.db import get_db, now_iso
from reports.admin_export import collect_admin_data


class FakeUser:
    def __init__(self, uid=1001):
        self.id = uid
        self.username = "owner"


class FakeMessage:
    def __init__(self):
        self.replies = []
        self.edits = []
        self.documents = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        return self

    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        return self

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.documents.append((filename, document))
        return self


class FakeQuery:
    def __init__(self, uid=1001):
        self.from_user = FakeUser(uid)
        self.message = FakeMessage()
        self.edits = []

    async def answer(self, *args, **kwargs):
        return True

    async def edit_message_text(self, text=None, reply_markup=None, **kwargs):
        self.edits.append(text)
        self.message.edits.append((text, reply_markup))
        return self.message

    async def edit_message_reply_markup(self, **kwargs):
        return self.message

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.message.documents.append((filename, document))
        return self.message


def _callbacks(markup):
    return [
        button.callback_data
        for row in (markup.inline_keyboard if markup else [])
        for button in row
    ]


async def _export(callback, fmt="csv"):
    q = FakeQuery()
    assert await route_admin(q, None, 1001, callback) is True
    assert q.message.documents, (callback, q.edits)
    filename, doc = q.message.documents[-1]
    payload = bytes(doc)
    if fmt == "csv":
        return filename, payload.decode("utf-8-sig")
    archive = zipfile.ZipFile(io.BytesIO(payload))
    joined = b"".join(
        archive.read(name) for name in archive.namelist()
        if name.endswith(".xml")
    ).decode("utf-8", "ignore")
    return filename, joined


@pytest.mark.asyncio
async def test_user_search_export_preserves_query_and_all_pages():
    db = await get_db()
    now = now_iso()
    for i in range(10):
        await db.insert("users", {
            "telegram_id": 6000 + i, "username": "filteralpha%d" % i,
            "display_name": "FilterAlpha User %d" % i, "state": "APPROVED",
            "created_at": now, "updated_at": now,
        })
    await db.insert("users", {
        "telegram_id": 7001, "username": "filterbeta", "display_name": "FilterBeta Other",
        "state": "REJECTED", "created_at": now, "updated_at": now,
    })

    q = FakeQuery()
    await users_access.show_search_results(q, 1001, "FilterAlpha", 1)
    calls = _callbacks(q.message.edits[-1][1])
    csv_calls = [c for c in calls if c.startswith("admin:export:users:search:") and ":csv" in c]
    xlsx_calls = [c for c in calls if c.startswith("admin:export:users:search:") and ":xlsx" in c]
    assert len(csv_calls) == 1 and csv_calls[0].endswith(":csv:all:RmlsdGVyQWxwaGE")
    assert len(csv_calls[0].encode("utf-8")) <= 64
    assert xlsx_calls

    _name, text = await _export(csv_calls[0], "csv")
    for i in range(10):
        assert "FilterAlpha User %d" % i in text
    assert "FilterBeta" not in text

    _name, xml = await _export(xlsx_calls[0], "xlsx")
    for i in range(10):
        assert "FilterAlpha User %d" % i in xml
    assert "FilterBeta" not in xml

    # A status view exports only that status, not the whole user table.
    q2 = FakeQuery()
    await users_access.show_user_list(q2, 1001, "REJECTED", 1)
    status_csv = [
        c for c in _callbacks(q2.message.edits[-1][1])
        if c.startswith("admin:export:users:rejected:") and ":csv" in c
    ][0]
    _name, text = await _export(status_csv, "csv")
    assert "FilterBeta Other" in text
    assert "FilterAlpha User 0" not in text


@pytest.mark.asyncio
async def test_source_search_and_view_export_preserve_filters_and_all_pages():
    db = await get_db()
    now = now_iso()
    for i in range(10):
        await db.execute(
            "INSERT INTO registry_entries (registry_number, host, resolved_ip, "
            "http_status, source_ref, target_type, origin, verification_status, "
            "first_discovered) VALUES (?,?,?,?,?,?,?,?,?)",
            (100 + i, "alpha-%d.example.com" % i, "203.0.113.%d" % (i + 1),
             200, "SRC-ALPHA-%d" % i, "DOMAIN", "IMPORTED", "VERIFIED", now),
        )
    await db.execute(
        "INSERT INTO registry_entries (registry_number, host, resolved_ip, "
        "http_status, source_ref, target_type, origin, verification_status, "
        "first_discovered) VALUES (?,?,?,?,?,?,?,?,?)",
        (999, "beta.example.com", "198.51.100.9", 404, "SRC-BETA",
         "HOST", "SCAN", "UNVERIFIED", now),
    )

    q = FakeQuery()
    await source_registry.show_search(q, 1001, "alpha-")
    calls = _callbacks(q.message.edits[-1][1])
    csv_call = [
        c for c in calls if c.startswith("admin:export:sources:all:") and ":csv" in c
    ][0]
    assert len(csv_call.encode("utf-8")) <= 64
    _name, text = await _export(csv_call, "csv")
    for i in range(10):
        assert "alpha-%d.example.com" % i in text
    assert "beta.example.com" not in text

    q2 = FakeQuery()
    await source_registry.show_view(q2, 1001, "domains", 1, query="alpha-3")
    csv_call2 = [
        c for c in _callbacks(q2.message.edits[-1][1])
        if c.startswith("admin:export:sources:domains:") and ":csv" in c
    ][0]
    _name, text = await _export(csv_call2, "csv")
    assert "alpha-3.example.com" in text
    assert "alpha-0.example.com" not in text
    assert "beta.example.com" not in text


@pytest.mark.asyncio
async def test_scan_status_exports_match_visible_filter_and_ignore_pagination():
    db = await get_db()
    now = now_iso()
    for i in range(10):
        await db.insert("scan_jobs", {
            "job_id": "SCAN-RUN-%d" % i, "user_telegram_id": 6000,
            "scan_type": "HOST_SCAN", "target": "run-%d.example.com" % i,
            "status": "RUNNING", "created_at": now, "started_at": now,
        })
    await db.insert("scan_jobs", {
        "job_id": "SCAN-FAILED-ONE", "user_telegram_id": 6000,
        "scan_type": "HOST_SCAN", "target": "failed.example.com",
        "status": "FAILED", "created_at": now, "started_at": now,
    })
    await db.insert("scan_jobs", {
        "job_id": "SCAN-INTERRUPTED-ONE", "user_telegram_id": 6000,
        "scan_type": "HOST_SCAN", "target": "interrupted.example.com",
        "status": "INTERRUPTED", "created_at": now, "started_at": now,
    })

    q = FakeQuery()
    await operations_ops.show_scan_list(q, 1001, "running", 1)
    running_csv = [
        c for c in _callbacks(q.message.edits[-1][1])
        if c.startswith("admin:export:scans:running:") and ":csv" in c
    ][0]
    _name, text = await _export(running_csv, "csv")
    for i in range(10):
        assert "SCAN-RUN-%d" % i in text
    assert "SCAN-FAILED-ONE" not in text

    q2 = FakeQuery()
    await operations_ops.show_scan_list(q2, 1001, "failed", 1)
    failed_csv = [
        c for c in _callbacks(q2.message.edits[-1][1])
        if c.startswith("admin:export:scans:failed:") and ":csv" in c
    ][0]
    _name, text = await _export(failed_csv, "csv")
    assert "SCAN-FAILED-ONE" in text
    assert "SCAN-INTERRUPTED-ONE" not in text


@pytest.mark.asyncio
async def test_report_date_ranges_are_preserved_and_match_dashboard_metrics():
    db = await get_db()
    now = datetime.now(timezone.utc)
    recent = now.isoformat()
    ten_days = (now - timedelta(days=10)).isoformat()
    forty_days = (now - timedelta(days=40)).isoformat()
    for job_id, target, when, user in (
        ("SCAN-REPORT-RECENT", "recent.example.com", recent, 6101),
        ("SCAN-REPORT-OLD10", "old10.example.com", ten_days, 6102),
        ("SCAN-REPORT-OLD40", "old40.example.com", forty_days, 6103),
    ):
        await db.insert("scan_jobs", {
            "job_id": job_id, "user_telegram_id": user, "scan_type": "HOST_SCAN",
            "target": target, "status": "COMPLETED", "created_at": when,
            "started_at": when, "finished_at": when,
        })
    await db.insert("report_records", {
        "report_id": "RPT-REPORT-RECENT", "report_type": "HOST_SCAN",
        "reference": "SCAN-REPORT-RECENT", "target": "recent.example.com",
        "owner_telegram_id": 6101, "format": "PDF", "status": "READY",
        "filename": "recent.pdf", "created_at": recent,
    })

    q = FakeQuery()
    await reporting_ops.dashboard(q, 1001, "7d")
    dashboard_csv = [
        c for c in _callbacks(q.message.edits[-1][1])
        if c.startswith("admin:export:reports:analytics:") and ":csv" in c
    ][0]
    assert dashboard_csv == "admin:export:reports:analytics:csv:7d"
    _name, text = await _export(dashboard_csv, "csv")
    assert "Last 7 days" in text
    sheets = await collect_admin_data("reports", "analytics", range_key="7d")
    metrics = {row[0]: row[1] for row in sheets[1][2]}
    assert metrics["Total scans"] == 1
    all_sheets = await collect_admin_data("reports", "analytics", range_key="all")
    all_metrics = {row[0]: row[1] for row in all_sheets[1][2]}
    assert all_metrics["Total scans"] == 3

    q2 = FakeQuery()
    await reporting_ops.scan_statistics(q2, 1001, "7d")
    stat_call = [
        c for c in _callbacks(q2.message.edits[-1][1])
        if c.startswith("admin:export:reports:statistics:") and ":xlsx" in c
    ][0]
    assert stat_call == "admin:export:reports:statistics:xlsx:7d"
    stat_sheets = await collect_admin_data("reports", "statistics", range_key="7d")
    stat_sheet = next(sheet for sheet in stat_sheets if sheet[0] == "🔢 Scan Statistics")
    host_row = next(row for row in stat_sheet[2] if row[0] == "HOST_SCAN")
    assert host_row[1] == 1  # only the scan inside the 7-day range
    _name, stat_csv = await _export(stat_call.replace(":xlsx:", ":csv:"), "csv")
    assert "HOST_SCAN" in stat_csv
    assert "Total" in stat_csv
    all_sheets = await collect_admin_data("reports", "statistics", range_key="all")
    all_sheet = next(sheet for sheet in all_sheets if sheet[0] == "🔢 Scan Statistics")
    all_host = next(row for row in all_sheet[2] if row[0] == "HOST_SCAN")
    assert all_host[1] == 3

    q3 = FakeQuery()
    await reporting_ops.user_analytics(q3, 1001, "7d")
    users_call = [
        c for c in _callbacks(q3.message.edits[-1][1])
        if c.startswith("admin:export:reports:users:") and ":csv" in c
    ][0]
    assert users_call == "admin:export:reports:users:csv:7d"
    user_sheets = await collect_admin_data("reports", "users", range_key="7d")
    user_ids = [row[0] for row in user_sheets[1][2]]
    assert 6101 in user_ids
    assert 6102 not in user_ids and 6103 not in user_ids

    q4 = FakeQuery()
    await reporting_ops.source_analytics(q4, 1001, "all")
    source_call = [
        c for c in _callbacks(q4.message.edits[-1][1])
        if c.startswith("admin:export:reports:sources:") and ":csv" in c
    ][0]
    _name, text = await _export(source_call, "csv")
    assert "Sources registered" in text


@pytest.mark.asyncio
async def test_report_archive_export_includes_all_pages_and_every_archive_source():
    db = await get_db()
    now = datetime.now(timezone.utc)
    for i in range(9):
        when = (now - timedelta(minutes=i)).isoformat()
        await db.insert("scan_jobs", {
            "job_id": "SCAN-ARCHIVE-%d" % i, "user_telegram_id": 6101,
            "scan_type": "HOST_SCAN", "target": "archive-%d.example.com" % i,
            "status": "COMPLETED", "created_at": when, "started_at": when,
            "finished_at": when,
        })
    await db.insert("report_records", {
        "report_id": "RPT-ARCHIVE-RECORD", "report_type": "HOST_SCAN",
        "reference": "SCAN-ARCHIVE-0", "target": "archive-record.example.com",
        "owner_telegram_id": 6101, "format": "PDF", "status": "READY",
        "filename": "archive.pdf", "created_at": now.isoformat(),
    })

    q = FakeQuery()
    await reporting_ops.report_archive(q, 1001, 1)
    archive_csv = [
        c for c in _callbacks(q.message.edits[-1][1])
        if c.startswith("admin:export:reports:archive:") and ":csv" in c
    ][0]
    _name, text = await _export(archive_csv, "csv")
    assert "RPT-ARCHIVE-RECORD" in text
    # Page 1 shows 6 records; the export must include all 9 scans plus the report record.
    for i in range(9):
        assert "archive-%d.example.com" % i in text


@pytest.mark.asyncio
async def test_invoice_status_export_matches_derived_visible_status_and_all_pages():
    db = await get_db()
    now = now_iso()
    for i in range(7):
        await db.insert("invoices", {
            "invoice_id": "INV-FILTER-PAID-%d" % i,
            "invoice_number": "INV-FILTER-PAID-%d" % i,
            "customer_telegram_id": 6000, "status": "PAID", "currency": "USD",
            "issue_date": now[:10], "due_date": now[:10], "total": 10,
            "amount_paid": 10, "balance": 0, "created_at": now, "updated_at": now,
        })
    await db.insert("invoices", {
        "invoice_id": "INV-FILTER-DERIVED", "invoice_number": "INV-FILTER-DERIVED",
        "customer_telegram_id": 6000, "status": "UNPAID", "currency": "USD",
        "issue_date": now[:10], "due_date": now[:10], "total": 10,
        "amount_paid": 10, "balance": 0, "created_at": now, "updated_at": now,
    })
    await db.insert("invoices", {
        "invoice_id": "INV-FILTER-DRAFT", "invoice_number": "INV-FILTER-DRAFT",
        "customer_telegram_id": 6000, "status": "DRAFT", "currency": "USD",
        "issue_date": now[:10], "due_date": now[:10], "total": 10,
        "amount_paid": 0, "balance": 10, "created_at": now, "updated_at": now,
    })

    q = FakeQuery()
    await invoice_admin.status_list(q, 1001, "paid", 1)
    paid_csv = [
        c for c in _callbacks(q.message.edits[-1][1])
        if c.startswith("admin:export:invoices:paid:") and ":csv" in c
    ][0]
    _name, text = await _export(paid_csv, "csv")
    for i in range(7):
        assert "INV-FILTER-PAID-%d" % i in text
    assert "INV-FILTER-DERIVED" in text  # derived as PAID from payment fields
    assert "INV-FILTER-DRAFT" not in text


@pytest.mark.asyncio
async def test_audit_search_filter_and_range_export_matches_audit_screen():
    db = await get_db()
    now = datetime.now(timezone.utc)
    old = (now - timedelta(days=40)).isoformat()
    await db.insert("audit_logs", {
        "timestamp": now.isoformat(), "actor_telegram_id": 1001,
        "action": "admin_filter_probe", "target_type": "system",
        "target_id": "needle-recent", "details": "needle recent detail", "severity": "INFO",
    })
    await db.insert("audit_logs", {
        "timestamp": now.isoformat(), "actor_telegram_id": 1001,
        "action": "admin_filter_probe", "target_type": "system",
        "target_id": "other-recent", "details": "other detail", "severity": "INFO",
    })
    await db.insert("audit_logs", {
        "timestamp": old, "actor_telegram_id": 1001,
        "action": "admin_filter_probe", "target_type": "system",
        "target_id": "needle-old", "details": "needle old detail", "severity": "INFO",
    })
    await db.insert("audit_logs", {
        "timestamp": now.isoformat(), "actor_telegram_id": 1001,
        "action": "user_filter_probe", "target_type": "user",
        "target_id": "needle-user", "details": "needle user detail", "severity": "INFO",
    })
    await db.insert("audit_logs", {
        "timestamp": now.isoformat(), "actor_telegram_id": 1001,
        "action": "setting_changed", "target_type": "setting",
        "target_id": "needle-setting", "details": "needle setting detail", "severity": "INFO",
    })

    q = FakeQuery()
    await system_admin.audit_logs(q, 1001, "admin", 1, query="needle", range_key="7d")
    calls = _callbacks(q.message.edits[-1][1])
    csv_call = [
        c for c in calls if c.startswith("admin:export:audit:admin:") and ":csv" in c
    ][0]
    assert len(csv_call.encode("utf-8")) <= 64
    _name, text = await _export(csv_call, "csv")
    assert "needle-recent" in text
    assert "needle-old" not in text
    assert "needle-user" not in text
    assert "other-recent" not in text

    q2 = FakeQuery()
    await system_admin.audit_logs(q2, 1001, "settings", 1, query="needle", range_key="all")
    setting_csv = [
        c for c in _callbacks(q2.message.edits[-1][1])
        if c.startswith("admin:export:audit:settings:") and ":csv" in c
    ][0]
    _name, text = await _export(setting_csv, "csv")
    assert "needle-setting" in text
    assert "needle-recent" not in text


@pytest.mark.asyncio
async def test_long_search_term_keeps_callback_within_telegram_limit():
    db = await get_db()
    now = now_iso()
    long_term = "LongSearchTerm-" + ("segment-" * 12) + "end"
    await db.insert("users", {
        "telegram_id": 6200, "username": "longsearchuser",
        "display_name": long_term, "state": "APPROVED",
        "created_at": now, "updated_at": now,
    })
    await db.insert("users", {
        "telegram_id": 6201, "username": "otherlonguser",
        "display_name": "Unrelated User", "state": "APPROVED",
        "created_at": now, "updated_at": now,
    })
    q = FakeQuery()
    await users_access.show_search_results(q, 1001, long_term, 1)
    csv_call = [
        c for c in _callbacks(q.message.edits[-1][1])
        if c.startswith("admin:export:users:search:") and ":csv" in c
    ][0]
    assert len(csv_call.encode("utf-8")) <= 64
    _name, text = await _export(csv_call, "csv")
    assert "longsearchuser" in text
    assert "otherlonguser" not in text


@pytest.mark.asyncio
async def test_system_provider_export_never_includes_api_keys():
    db = await get_db()
    await db.insert("provider_config", {
        "provider_name": "filter_provider", "category": "INTELLIGENCE",
        "enabled": 1, "api_key": "provider-secret-key-123",
        "health_status": "OK", "error_count": 0,
    })
    sheets = await collect_admin_data("system", "providers")
    headers = sheets[1][1]
    assert "api_key" not in headers
    joined = " ".join(str(cell) for row in sheets[1][2] for cell in row)
    assert "provider-secret-key-123" not in joined


@pytest.mark.asyncio
async def test_user_activity_and_permissions_exports_preserve_filters():
    db = await get_db()
    now = now_iso()
    await db.insert("user_activity", {
        "user_telegram_id": 6301, "activity_type": "scan_started",
        "detail": "target-alpha activity", "created_at": now,
    })
    await db.insert("user_activity", {
        "user_telegram_id": 6302, "activity_type": "scan_started",
        "detail": "target-beta activity", "created_at": now,
    })

    q = FakeQuery()
    await users_access.show_activity(q, 1001, target_id=6301)
    calls = _callbacks(q.message.edits[-1][1])
    activity_csv = [
        c for c in calls if c.startswith("admin:export:users:activity:") and ":csv" in c
    ][0]
    _name, text = await _export(activity_csv, "csv")
    assert "target-alpha activity" in text
    assert "target-beta activity" not in text
    assert "6301" in text

    await db.insert("administrators", {
        "telegram_id": 8801, "permissions": "reports",
        "appointed_at": now, "active": 1,
    })
    await db.insert("administrators", {
        "telegram_id": 8802, "permissions": "reports",
        "appointed_at": now, "removed_at": now, "active": 0,
    })
    q2 = FakeQuery()
    await users_access.show_permissions(q2, 1001)
    calls2 = _callbacks(q2.message.edits[-1][1])
    perms_csv = [
        c for c in calls2 if c.startswith("admin:export:users:permissions:") and ":csv" in c
    ][0]
    _name, perms_text = await _export(perms_csv, "csv")
    assert "8801" in perms_text
    assert "8802" not in perms_text


@pytest.mark.asyncio
async def test_source_pagination_and_duplicate_focus_keep_active_filters():
    db = await get_db()
    now = now_iso()
    for i in range(12):
        await db.execute(
            "INSERT INTO registry_entries (registry_number, host, resolved_ip, "
            "http_status, source_ref, target_type, origin, verification_status, "
            "first_discovered) VALUES (?,?,?,?,?,?,?,?,?)",
            (200 + i, "pagetoken-%d.example.com" % i, "203.0.113.%d" % (i + 1),
             200, "SRC-PAGE-%d" % i, "DOMAIN", "IMPORTED", "VERIFIED", now),
        )
    q = FakeQuery()
    await source_registry.show_view(q, 1001, "all", 1, query="pagetoken")
    calls = _callbacks(q.message.edits[-1][1])
    next_cb = [
        c for c in calls if c.startswith("admin:src:view:all:2:")
    ][0]
    assert len(next_cb.encode("utf-8")) <= 64
    q2 = FakeQuery()
    assert await route_admin(q2, None, 1001, next_cb) is True
    next_calls = _callbacks(q2.message.edits[-1][1])
    assert any(c.startswith("admin:export:sources:all:") and ":csv:" in c for c in next_calls)
    export_cb = [
        c for c in next_calls if c.startswith("admin:export:sources:all:") and ":csv" in c
    ][0]
    assert len(export_cb.encode("utf-8")) <= 64
    _name, text = await _export(export_cb, "csv")
    assert "pagetoken-11.example.com" in text
    assert "pagetoken-0.example.com" in text

    await db.execute(
        "INSERT INTO registry_entries (registry_number, host, resolved_ip, "
        "http_status, source_ref, target_type, origin, verification_status, "
        "first_discovered) VALUES (?,?,?,?,?,?,?,?,?)",
        (501, "dup.example.com", "203.0.113.51", 200, "SRC-DUP-1",
         "DOMAIN", "IMPORTED", "VERIFIED", now),
    )
    await db.execute(
        "INSERT INTO registry_entries (registry_number, host, resolved_ip, "
        "http_status, source_ref, target_type, origin, verification_status, "
        "first_discovered) VALUES (?,?,?,?,?,?,?,?,?)",
        (502, "https://dup.example.com/", "203.0.113.51", 200, "SRC-DUP-2",
         "DOMAIN", "IMPORTED", "VERIFIED", now),
    )
    await db.execute(
        "INSERT INTO registry_entries (registry_number, host, resolved_ip, "
        "http_status, source_ref, target_type, origin, verification_status, "
        "first_discovered) VALUES (?,?,?,?,?,?,?,?,?)",
        (503, "other.example.com", "203.0.113.53", 200, "SRC-DUP-3",
         "DOMAIN", "IMPORTED", "VERIFIED", now),
    )
    await db.execute(
        "INSERT INTO registry_entries (registry_number, host, resolved_ip, "
        "http_status, source_ref, target_type, origin, verification_status, "
        "first_discovered) VALUES (?,?,?,?,?,?,?,?,?)",
        (504, "other.example.com.", "203.0.113.53", 200, "SRC-DUP-4",
         "DOMAIN", "IMPORTED", "VERIFIED", now),
    )
    q3 = FakeQuery()
    await source_registry.show_duplicates(q3, 1001, focus_number=501)
    dup_calls = _callbacks(q3.message.edits[-1][1])
    dup_csv = [
        c for c in dup_calls
        if c.startswith("admin:export:sources:duplicates:") and ":csv" in c
    ][0]
    _name, dup_text = await _export(dup_csv, "csv")
    assert "dup.example.com" in dup_text
    assert "other.example.com" not in dup_text


@pytest.mark.asyncio
async def test_reporting_source_range_export_matches_screen_metrics():
    db = await get_db()
    now = datetime.now(timezone.utc)
    recent = now.isoformat()
    old = (now - timedelta(days=40)).isoformat()
    for number, host, when in (
        (701, "range-recent.example.com", recent),
        (702, "range-old.example.com", old),
    ):
        await db.execute(
            "INSERT INTO registry_entries (registry_number, host, resolved_ip, "
            "http_status, source_ref, target_type, origin, verification_status, "
            "first_discovered) VALUES (?,?,?,?,?,?,?,?,?)",
            (number, host, "203.0.113.70", 200, "SRC-RANGE-%d" % number,
             "DOMAIN", "IMPORTED", "VERIFIED", when),
        )
    q = FakeQuery()
    await reporting_ops.source_analytics(q, 1001, "7d")
    text = q.message.edits[-1][0]
    assert "Last 7 days" in text
    assert "SOURCES REGISTERED" in text
    calls = _callbacks(q.message.edits[-1][1])
    export_cb = [
        c for c in calls if c.startswith("admin:export:reports:sources:") and ":csv" in c
    ][0]
    assert export_cb.endswith(":csv:7d")
    sheets_7d = await collect_admin_data("reports", "sources", range_key="7d")
    summary_7d = {row[0]: row[1] for row in sheets_7d[1][2]}
    assert summary_7d["Date range"] == "Last 7 days"
    assert summary_7d["Sources registered"] == 1
    sheets_all = await collect_admin_data("reports", "sources", range_key="all")
    summary_all = {row[0]: row[1] for row in sheets_all[1][2]}
    assert summary_all["Sources registered"] == 2
    _name, csv_text = await _export(export_cb, "csv")
    assert "Last 7 days" in csv_text
    assert "Sources registered" in csv_text


@pytest.mark.asyncio
async def test_evidence_search_and_category_export_and_navigation_preserve_filters():
    db = await get_db()
    now = now_iso()
    for i in range(12):
        await db.insert("evidence_records", {
            "evidence_id": "EV-FILTER-%02d" % i,
            "image_scan_id": "IMG-FILTER-%02d" % i,
            "owner_telegram_id": 6301,
            "target": "needle-evidence-%02d.example.com" % i,
            "category": "IMAGE", "filename": "evidence-%d.png" % i,
            "processing_status": "COMPLETED", "created_at": now,
            "updated_at": now,
        })
    await db.insert("evidence_records", {
        "evidence_id": "EV-FILTER-DOC", "image_scan_id": "IMG-FILTER-DOC",
        "owner_telegram_id": 6301, "target": "needle-doc.example.com",
        "category": "DOCUMENT", "filename": "doc.pdf",
        "processing_status": "COMPLETED", "created_at": now, "updated_at": now,
    })
    q = FakeQuery()
    await reporting_ops.evidence_gallery(q, 1001, 1, query="needle", category="IMAGE")
    calls = _callbacks(q.message.edits[-1][1])
    next_cb = [
        c for c in calls if c.startswith("admin:rep:evidence:2:")
    ][0]
    assert len(next_cb.encode("utf-8")) <= 64
    export_cb = [
        c for c in calls if c.startswith("admin:export:reports:evidence:") and ":csv" in c
    ][0]
    _name, text = await _export(export_cb, "csv")
    assert "EV-FILTER-00" in text
    assert "needle-doc.example.com" not in text
    assert "Category" in text and "IMAGE" in text

    q2 = FakeQuery()
    assert await route_admin(q2, None, 1001, next_cb) is True
    next_text = q2.message.edits[-1][0]
    assert "needle" in next_text
    next_calls = _callbacks(q2.message.edits[-1][1])
    next_export = [
        c for c in next_calls if c.startswith("admin:export:reports:evidence:") and ":csv" in c
    ][0]
    _name, next_csv = await _export(next_export, "csv")
    assert "needle-evidence-" in next_csv
    assert "needle-doc.example.com" not in next_csv


@pytest.mark.asyncio
async def test_audit_navigation_and_filter_buttons_keep_search_and_range():
    db = await get_db()
    now = datetime.now(timezone.utc)
    old = (now - timedelta(days=40)).isoformat()
    for i in range(12):
        await db.insert("audit_logs", {
            "timestamp": now.isoformat(), "actor_telegram_id": 1001,
            "action": "admin_navigation_probe", "target_type": "system",
            "target_id": "needle-page-%02d" % i, "details": "needle detail",
            "severity": "INFO",
        })
    await db.insert("audit_logs", {
        "timestamp": old, "actor_telegram_id": 1001,
        "action": "admin_navigation_probe", "target_type": "system",
        "target_id": "needle-old-page", "details": "needle old detail",
        "severity": "INFO",
    })
    q = FakeQuery()
    await system_admin.audit_logs(q, 1001, "admin", 1, query="needle", range_key="7d")
    calls = _callbacks(q.message.edits[-1][1])
    next_cb = [
        c for c in calls if c.startswith("admin:sys:audit:admin:2:7d:")
    ][0]
    assert len(next_cb.encode("utf-8")) <= 64
    filter_cb = [
        c for c in calls if c.startswith("admin:sys:audit:security:1:7d:")
    ][0]
    assert len(filter_cb.encode("utf-8")) <= 64
    export_cb = [
        c for c in calls if c.startswith("admin:export:audit:admin:") and ":csv:7d:" in c
    ][0]
    assert len(export_cb.encode("utf-8")) <= 64

    q2 = FakeQuery()
    assert await route_admin(q2, None, 1001, next_cb) is True
    assert "needle" in q2.message.edits[-1][0]
    next_calls = _callbacks(q2.message.edits[-1][1])
    next_export = [
        c for c in next_calls if c.startswith("admin:export:audit:admin:") and ":csv:7d:" in c
    ][0]
    _name, text = await _export(next_export, "csv")
    assert "needle-page-" in text
    assert "needle-old-page" not in text

    q3 = FakeQuery()
    assert await route_admin(q3, None, 1001, filter_cb) is True
    assert "needle" in q3.message.edits[-1][0]
    q4 = FakeQuery()
    assert await route_admin(q4, None, 1001, export_cb) is True
    assert q4.message.documents
    _name, csv_text = await _export(export_cb, "csv")
    assert "needle-page-" in csv_text
    assert "needle-old-page" not in csv_text
