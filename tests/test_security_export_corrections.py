"""Regression tests for export authorization, sensitive settings and export errors."""
import base64
import io
import logging
import re
import sqlite3
import zipfile
from datetime import datetime, timedelta, timezone

import pytest

from bot.handlers.admin_router import route_admin
from database.db import get_db, now_iso
from reports import admin_export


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


async def _export(callback, fmt="csv", uid=1001):
    q = FakeQuery(uid)
    assert await route_admin(q, None, uid, callback) is True
    assert q.message.documents, (callback, q.edits)
    filename, doc = q.message.documents[-1]
    payload = bytes(doc)
    if fmt == "csv":
        return filename, payload.decode("utf-8-sig")
    archive = zipfile.ZipFile(io.BytesIO(payload))
    joined = b"".join(archive.read(name) for name in archive.namelist()).decode("utf-8", "ignore")
    return filename, joined


async def _admin(db, uid, permissions):
    await db.insert("administrators", {
        "telegram_id": uid, "is_primary_owner": 0, "is_backup_owner": 0,
        "permissions": permissions, "appointed_by": 1001,
        "appointed_at": now_iso(), "active": 1,
    })


@pytest.mark.asyncio
async def test_export_permissions_are_enforced_per_view_and_denials_are_audited():
    db = await get_db()
    await _admin(db, 9101, "request_approval")
    await _admin(db, 9102, "system_settings")
    await _admin(db, 9103, "backups_recovery")
    await _admin(db, 9104, "provider_configuration")
    await _admin(db, 9105, "*")
    await db.insert("users", {
        "telegram_id": 9200, "username": "protected_admin",
        "display_name": "Protected Person", "state": "APPROVED",
        "created_at": now_iso(), "updated_at": now_iso(),
    })
    await db.insert("administrators", {
        "telegram_id": 9200, "is_primary_owner": 0, "is_backup_owner": 0,
        "permissions": "*", "appointed_by": 1001,
        "appointed_at": now_iso(), "active": 1,
    })

    denied = [
        (9101, "admin:export:users:admins:csv:all"),
        (9101, "admin:export:users:permissions:csv:all"),
        (9102, "admin:export:system:backup:csv:all"),
        (9102, "admin:export:system:providers:csv:all"),
    ]
    for uid, callback in denied:
        q = FakeQuery(uid)
        assert await route_admin(q, None, uid, callback) is True
        assert not q.message.documents
        assert any("Insufficient" in str(text) or "permission" in str(text).lower()
                   for text, _markup in q.message.edits)
        assert "Protected Person" not in str(q.edits)

    audit = await db.fetchall(
        "SELECT target_id, details FROM audit_logs "
        "WHERE actor_telegram_id=? AND action='admin_export_denied' ORDER BY id",
        (9101,),
    )
    assert len(audit) == 2
    assert {row["target_id"] for row in audit} == {
        "users/admins", "users/permissions",
    }
    assert all("permission_denied" in row["details"] for row in audit)
    audit_sys = await db.fetchall(
        "SELECT target_id FROM audit_logs "
        "WHERE actor_telegram_id=? AND action='admin_export_denied'",
        (9102,),
    )
    assert {row["target_id"] for row in audit_sys} == {
        "system/backup", "system/providers",
    }

    # Specific permissions and full authorization still work.
    for uid, callback in [
        (9103, "admin:export:system:backup:csv:all"),
        (9104, "admin:export:system:providers:csv:all"),
        (9101, "admin:export:users:all:csv:all"),
        (9105, "admin:export:system:backup:csv:all"),
        (9105, "admin:export:system:providers:csv:all"),
        (9105, "admin:export:users:admins:csv:all"),
    ]:
        await _export(callback, "csv", uid)


@pytest.mark.asyncio
async def test_system_exports_omit_recovery_payment_and_secret_material():
    db = await get_db()
    now = now_iso()
    secrets = {
        "recovery_material": "ENCRYPTED_RECOVERY_MATERIAL_SECRET",
        "payment_instructions": "PAYMENT_INSTRUCTIONS_SECRET",
        "api_key": "API_KEY_SECRET_VALUE",
        "webhook_secret": "WEBHOOK_SECRET_VALUE",
        "encryption_key": "ENCRYPTION_KEY_SECRET_VALUE",
    }
    ordinary = {
        "app_name": "Visible HOSTINTEL App",
        "support_telegram": "@visible_support",
        "timezone": "Asia/Colombo",
    }
    for key, value in {**secrets, **ordinary}.items():
        await db.insert("system_settings", {
            "key": key, "value": value, "updated_at": now,
        })

    for view in ("config", "security"):
        for fmt in ("csv", "xlsx"):
            _filename, text = await _export(
                "admin:export:system:%s:%s:all" % (view, fmt), fmt,
            )
            for value in secrets.values():
                assert value not in text
            for key in secrets:
                assert key not in text
            for value in ordinary.values():
                assert value in text


@pytest.mark.asyncio
async def test_malformed_and_expired_search_tokens_fail_without_export():
    assert admin_export.decode_admin_query(None) is None
    assert admin_export.decode_admin_query(admin_export.encode_admin_query("FilterAlpha")) == "FilterAlpha"
    long_token = admin_export.encode_admin_query("LongSearchTerm-" + ("part-" * 12))
    assert long_token.startswith("~")
    assert admin_export.decode_admin_query(long_token).startswith("LongSearchTerm-")

    admin_export._QUERY_CACHE.clear()
    with pytest.raises(admin_export.AdminExportError):
        admin_export.decode_admin_query(long_token)

    for bad in ("%%%", "__4", "RmlsdG", "RmlsdGVyQWxwaGE!", "IA", ""):
        with pytest.raises(admin_export.AdminExportError):
            admin_export.decode_admin_query(bad)

    # Every non-empty malformed/expired token passed through the router fails
    # closed and never returns a document.
    expired = admin_export.encode_admin_query("AnotherLongSearchTerm-" + ("value-" * 8))
    admin_export._QUERY_CACHE.clear()
    for token in ("%%%", "__4", "RmlsdG", "RmlsdGVyQWxwaGE!", "IA", "", expired):
        q = FakeQuery(1001)
        assert await route_admin(
            q, None, 1001, "admin:export:users:search:csv:all:%s" % token,
        ) is True
        assert not q.message.documents
        assert any("filter" in str(text).lower() for text, _markup in q.message.edits)


@pytest.mark.asyncio
async def test_source_duplicate_screen_analytics_and_exports_share_normalization():
    db = await get_db()
    now = now_iso()
    hosts = [
        (1, "https://Example.COM./path"), (2, "example.com"),
        (3, "sub.example.org."), (4, "HTTP://SUB.EXAMPLE.ORG/a"),
        (5, "unique.test"),
        (6, "dismissed.test"), (7, "https://DISMISSED.TEST./x"),
    ]
    for number, host in hosts:
        await db.insert("registry_entries", {
            "registry_number": number, "host": host, "first_discovered": now,
            "last_verified": now, "verification_status": "VERIFIED",
            "status": "ACTIVE", "target_type": "URL" if "://" in host else "HOST",
            "origin": "TEST", "source_ref": "SRC-%06d" % number,
        })
    await db.insert("source_duplicate_dismissals", {
        "pair_key": "dismissed.test", "dismissed_by": 1001, "dismissed_at": now,
    })

    from bot.handlers import reporting_ops, source_registry
    stats = await source_registry.source_stats()
    assert stats["duplicates"] == 2
    assert set(stats["duplicate_groups"]) == {"example.com", "sub.example.org"}

    q = FakeQuery()
    await source_registry.show_duplicates(q, 1001)
    screen_text = q.message.edits[-1][0]
    assert "example.com" in screen_text
    assert "sub.example.org" in screen_text
    assert "dismissed.test" not in screen_text

    _name, text = await _export("admin:export:sources:duplicates:csv:all")
    for host in (
        "https://Example.COM./path", "example.com",
        "sub.example.org.", "HTTP://SUB.EXAMPLE.ORG/a",
    ):
        assert host in text
    assert "dismissed.test" not in text
    assert "DISMISSED.TEST" not in text

    q2 = FakeQuery()
    await reporting_ops.source_analytics(q2, 1001, "all")
    analytics_text = q2.message.edits[-1][0]
    assert re.search(r"Duplicate records.*?2", analytics_text, re.S | re.I)

    sheets = await admin_export.collect_admin_data("reports", "sources")
    metrics = {row[0]: row[1] for row in sheets[1][2]}
    assert metrics["Duplicate records"] == 2
    _name, report_text = await _export("admin:export:reports:sources:csv:all")
    assert "Duplicate records" in report_text

    # A newly dismissed pair is excluded from every surface.
    await db.insert("source_duplicate_dismissals", {
        "pair_key": "sub.example.org", "dismissed_by": 1001, "dismissed_at": now,
    })
    stats_after = await source_registry.source_stats()
    assert stats_after["duplicates"] == 1
    assert set(stats_after["duplicate_groups"]) == {"example.com"}


@pytest.mark.asyncio
async def test_export_query_failure_is_not_a_successful_empty_file(monkeypatch, caplog):
    # Legitimate empty result still exports successfully.
    name, text = await _export("admin:export:users:all:csv:all")
    assert name == "admin-users-all.csv"
    assert text

    db = await get_db()
    original = db.fetchall

    async def broken_fetch(sql, params=()):
        if "FROM users" in sql:
            raise sqlite3.OperationalError("simulated database failure")
        return await original(sql, params)

    monkeypatch.setattr(db, "fetchall", broken_fetch)
    q = FakeQuery(1001)
    with caplog.at_level(logging.ERROR):
        assert await route_admin(
            q, None, 1001, "admin:export:users:all:csv:all",
        ) is True
    assert not q.message.documents
    assert q.message.edits
    assert "Admin export query failed for table users" in caplog.text


@pytest.mark.asyncio
async def test_archive_truncation_is_explicit_in_screen_and_exports(monkeypatch):
    db = await get_db()
    now = datetime.now(timezone.utc)
    base = {
        "user_telegram_id": 1001, "scan_type": "HOST_SCAN", "status": "COMPLETED",
        "mode": "auto",
    }
    for i in range(2):
        when = (now - timedelta(seconds=i)).isoformat()
        await db.insert("scan_jobs", {
            **base, "job_id": "SCAN-CAP-%d" % i, "target": "cap-%d" % i,
            "created_at": when, "started_at": when, "finished_at": when,
        })
    data = await admin_export.collect_archive()
    assert data["truncated_any"] is False

    for i in range(2, 201):
        when = (now - timedelta(seconds=i)).isoformat()
        target = "CAP-OLD" if i == 0 else "cap-%d" % i
        await db.insert("scan_jobs", {
            **base, "job_id": "SCAN-CAP-%d" % i, "target": target,
            "created_at": when, "started_at": when, "finished_at": when,
        })
    data = await admin_export.collect_archive()
    assert data["truncated"]["scans"] is True
    assert len(data["scans"]) == 200
    assert all(item["target"] != "CAP-OLD" for item in data["items"])
    assert "newest 200 scans" in data["limit_message"]

    from bot.handlers import reporting_ops
    q = FakeQuery()
    await reporting_ops.report_archive(q, 1001, 1)
    screen_text = q.message.edits[-1][0]
    assert "newest 200 scans" in screen_text
    assert "LIMITED" in screen_text or "limited" in screen_text

    name, text = await _export("admin:export:reports:archive:csv:all")
    assert name == "admin-reports-archive.csv"
    # CSV is a clean single table with the real header on row 1.
    assert text.splitlines()[0].startswith("🆔 Report ID,")
    assert "DOCUMENT INFORMATION" not in text
    assert "CAP-OLD" not in text

    _name, xml = await _export("admin:export:reports:archive:xlsx:all", "xlsx")
    assert "Archive Coverage" in xml
    assert "LIMITED" in xml and "newest 200 scans" in xml
    assert "CAP-OLD" not in xml

    # Image and report limits use the same shared archive helper and reporting.
    monkeypatch.setattr(admin_export, "ARCHIVE_SCAN_LIMIT", 2)
    monkeypatch.setattr(admin_export, "ARCHIVE_IMAGE_LIMIT", 2)
    monkeypatch.setattr(admin_export, "ARCHIVE_REPORT_LIMIT", 2)
    for i in range(3):
        await db.insert("image_scans", {
            "image_scan_id": "IMG-CAP-%d" % i, "user_telegram_id": 1001,
            "filename": "img-%d.png" % i, "status": "COMPLETED",
            "created_at": now.isoformat(),
        })
        await db.insert("report_records", {
            "report_id": "RPT-CAP-%d" % i, "report_type": "HOST_SCAN",
            "reference": "SCAN-CAP-%d" % i, "target": "report-%d" % i,
            "owner_telegram_id": 1001, "format": "PDF", "status": "READY",
            "created_at": now.isoformat(),
        })
    capped = await admin_export.collect_archive()
    assert capped["truncated"] == {"scans": True, "images": True, "records": True}
    assert len(capped["images"]) == 2 and len(capped["records"]) == 2
    assert len(capped["scans"]) == 2


@pytest.mark.asyncio
async def test_csv_is_explicitly_primary_sheet_while_xlsx_keeps_all_sheets():
    db = await get_db()
    when = now_iso()
    await db.insert("scan_jobs", {
        "job_id": "SCAN-L3", "user_telegram_id": 1001,
        "scan_type": "HOST_SCAN", "target": "l3.example.com",
        "status": "COMPLETED", "created_at": when, "started_at": when,
        "finished_at": when,
    })
    expectations = {
        "analytics": ("Analytics Dashboard", "Last 7 Days"),
        "statistics": ("Scan Statistics", "Bulk Operations"),
    }
    for view, (primary, secondary) in expectations.items():
        csv_name, csv_text = await _export(
            "admin:export:reports:%s:csv:all" % view, "csv",
        )
        assert csv_name == "admin-reports-%s-primary.csv" % view
        # CSV stays one clean table; metadata and all sheets live in XLSX.
        assert "DOCUMENT INFORMATION" not in csv_text
        header = csv_text.splitlines()[0]
        assert header and not header.startswith("📄")
        assert "Metric" in header or "Scan type" in header
        assert secondary not in csv_text
        if view == "analytics":
            assert "Total scans" in csv_text
        else:
            assert "HOST_SCAN" in csv_text

        xlsx_name, xlsx_xml = await _export(
            "admin:export:reports:%s:xlsx:all" % view, "xlsx",
        )
        assert xlsx_name == "admin-reports-%s.xlsx" % view
        assert primary in xlsx_xml
        assert secondary in xlsx_xml
        assert "Metadata" in xlsx_xml

    # A single-sheet report export keeps its original filename.
    single_name, single_text = await _export(
        "admin:export:reports:reports:csv:all", "csv",
    )
    assert single_name == "admin-reports-reports.csv"
    assert single_text.splitlines()[0].startswith("🆔 Report ID,")
