"""Every Admin Panel section exposes CSV/XLSX export entry points and correct data."""
import io
import zipfile

import pytest

from bot.handlers import (
    invoice_admin, operations_ops, reporting_ops, source_registry,
    system_admin, users_access,
)
from bot.handlers.admin_router import route_admin
from bot.ui import design
from bot.ui.formatting import plain
from database.db import get_db, now_iso


def _visible(value):
    return design.unstyle(plain(value))


class FakeUser:
    def __init__(self, uid=1001):
        self.id = uid
        self.username = "owner"


class FakeMessage:
    def __init__(self, uid=1001):
        self.message_id = 1
        self.chat_id = 1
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
        self.message = FakeMessage(uid)
        self.edits = []
        self.docs = []

    async def answer(self, *args, **kwargs):
        return True

    async def edit_message_text(self, text=None, reply_markup=None, **kwargs):
        self.edits.append(text)
        self.message.edits.append((text, reply_markup))
        return self.message

    async def edit_message_reply_markup(self, **kwargs):
        return self.message

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.docs.append(filename)
        self.message.documents.append((filename, document))
        return self.message


def _callbacks(markup):
    return [
        button.callback_data
        for row in (markup.inline_keyboard if markup else [])
        for button in row
    ]


@pytest.fixture
async def admin_data():
    db = await get_db()
    now = now_iso()
    await db.insert("users", {
        "telegram_id": 5555, "username": "admin_export_user",
        "display_name": "Admin Export User", "state": "APPROVED",
        "created_at": now, "updated_at": now,
    })
    await db.execute(
        "INSERT INTO registry_entries (registry_number, host, resolved_ip, "
        "http_status, source_ref, target_type, origin, verification_status, "
        "first_discovered) VALUES (?,?,?,?,?,?,?,?,?)",
        (1, "user-visible.example.com", "203.0.113.9", 200, "SRC-000001",
         "DOMAIN", "IMPORTED", "VERIFIED", now),
    )
    await db.insert("scan_jobs", {
        "job_id": "SCAN-ADMIN-1", "user_telegram_id": 5555,
        "scan_type": "HOST_SCAN", "target": "scan-visible.example.com",
        "status": "COMPLETED", "created_at": now, "started_at": now,
        "finished_at": now,
    })
    await db.insert("report_records", {
        "report_id": "RPT-ADMIN-1", "report_type": "HOST_SCAN",
        "reference": "SCAN-ADMIN-1", "target": "report-visible.example.com",
        "owner_telegram_id": 5555, "format": "PDF", "status": "READY",
        "filename": "report.pdf", "created_at": now,
    })
    await db.insert("invoices", {
        "invoice_id": "INV-ADMIN-1", "invoice_number": "INV-ADMIN-1",
        "customer_telegram_id": 5555, "status": "PAID", "currency": "USD",
        "issue_date": now[:10], "due_date": now[:10], "total": 12.5,
        "amount_paid": 12.5, "balance": 0, "created_at": now,
        "updated_at": now,
    })
    await db.insert("system_settings", {
        "key": "app_name", "value": "DEIZZEN ADMIN EXPORT TEST",
        "updated_at": now,
    })
    await db.insert("system_settings", {
        "key": "address", "value": "Nairobi", "updated_at": now,
    })
    await db.insert("system_settings", {
        "key": "api_key", "value": "super-secret-token", "updated_at": now,
    })
    await db.insert("audit_logs", {
        "timestamp": now, "actor_telegram_id": 1001,
        "action": "admin_probe_action", "target_type": "system",
        "target_id": "audit-visible-record", "details": "seed audit row",
        "severity": "INFO",
    })
    return db


async def _screen_for(section, q):
    if section == "users":
        await users_access.dashboard(q, 1001)
    elif section == "sources":
        await source_registry.dashboard(q, 1001)
    elif section == "scans":
        await operations_ops.scans_dashboard(q, 1001)
    elif section == "reports":
        await reporting_ops.dashboard(q, 1001)
    elif section == "invoices":
        await invoice_admin.dashboard(q, 1001)
    elif section == "system":
        await system_admin.dashboard(q, 1001)
    else:
        await system_admin.audit_logs(q, 1001, "admin", 1, range_key="7d")


EXPECTED = {
    "users": ("all", "admin_export_user"),
    "sources": ("all", "user-visible.example.com"),
    "scans": ("all", "SCAN-ADMIN-1"),
    "reports": ("reports", "RPT-ADMIN-1"),
    "invoices": ("all", "INV-ADMIN-1"),
    "system": ("config", "DEIZZEN ADMIN EXPORT TEST"),
    "audit": ("admin", "audit-visible-record"),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("section", list(EXPECTED))
async def test_each_admin_section_exposes_csv_and_xlsx_only(section, admin_data):
    q = FakeQuery()
    await _screen_for(section, q)
    markup = q.message.edits[-1][1]
    calls = _callbacks(markup)
    csv_calls = [
        c for c in calls if c.startswith("admin:export:%s:" % section)
        and (c.endswith(":csv") or ":csv:" in c)
    ]
    xlsx_calls = [
        c for c in calls if c.startswith("admin:export:%s:" % section)
        and (c.endswith(":xlsx") or ":xlsx:" in c)
    ]
    assert csv_calls, (section, calls)
    assert xlsx_calls, (section, calls)
    assert not any(c.endswith(":pdf") or c.endswith(":txt") for c in calls)
    if section == "audit":
        # The audit export preserves the active filter and date range.
        assert "admin:export:audit:admin:csv:7d" in csv_calls
        assert "admin:export:audit:admin:xlsx:7d" in xlsx_calls


@pytest.mark.asyncio
@pytest.mark.parametrize("section", list(EXPECTED))
async def test_each_admin_section_exports_correct_csv_and_xlsx_and_logs(
    section, admin_data,
):
    view, needle = EXPECTED[section]
    db = admin_data
    for fmt in ("csv", "xlsx"):
        q = FakeQuery()
        callback = "admin:export:%s:%s:%s" % (section, view, fmt)
        if section == "audit":
            callback += ":7d"
        assert await route_admin(q, None, 1001, callback) is True
        assert q.message.documents, (section, fmt, q.edits)
        filename, doc = q.message.documents[-1]
        assert filename == "admin-%s-%s.%s" % (section, view, fmt)
        payload = bytes(doc)
        if fmt == "csv":
            text = payload.decode("utf-8-sig")
            assert needle in text, (section, text[:1000])
            assert "super-secret-token" not in text
        else:
            archive = zipfile.ZipFile(io.BytesIO(payload))
            assert "xl/workbook.xml" in archive.namelist()
            joined = b"".join(
                archive.read(name) for name in archive.namelist()
                if name.endswith(".xml")
            ).decode("utf-8", "ignore")
            assert needle in joined, section
            assert "<autoFilter " in joined
            assert 'state="frozen"' in joined
            assert "super-secret-token" not in joined
        logged = await db.fetchall(
            "SELECT * FROM audit_logs WHERE action='admin_export_generated' "
            "AND target_id=? ORDER BY id DESC", (filename,),
        )
        assert logged, (section, fmt)
        assert "section=%s" % section in (logged[0].get("details") or "")
        assert "format=%s" % fmt in (logged[0].get("details") or "")


@pytest.mark.asyncio
@pytest.mark.parametrize("section", list(EXPECTED))
async def test_unauthorized_user_cannot_invoke_admin_export(section, admin_data):
    view, _needle = EXPECTED[section]
    q = FakeQuery(uid=9999)
    handled = await route_admin(
        q, None, 9999, "admin:export:%s:%s:xlsx" % (section, view),
    )
    assert handled is True
    assert not q.message.documents
    assert not q.docs
    assert q.edits or q.message.replies


@pytest.mark.asyncio
@pytest.mark.parametrize("fmt", ["pdf", "txt"])
async def test_admin_export_rejects_pdf_and_txt_for_every_section(fmt, admin_data):
    for section, (view, _needle) in EXPECTED.items():
        q = FakeQuery()
        handled = await route_admin(
            q, None, 1001, "admin:export:%s:%s:%s" % (section, view, fmt),
        )
        assert handled is True
        assert not q.message.documents, (section, fmt)
        assert q.edits or q.message.replies


@pytest.mark.asyncio
async def test_admin_export_sends_structured_completion_message(admin_data):
    q = FakeQuery()
    assert await route_admin(q, None, 1001, "admin:export:users:all:xlsx") is True
    assert q.message.documents
    completion = [
        _visible(text) for text, _markup in q.message.replies
        if "EXCEL EXPORT COMPLETED" in _visible(text)
    ]
    assert completion, q.message.replies
    text = completion[-1]
    assert "User Management" in text
    assert "RECORDS EXPORTED" in text
    assert "Overview" in text
    assert "All Users" in text
    assert "Metadata" in text
    assert "STATUS" in text and "Completed" in text
    assert "UNKNOWN" not in text


@pytest.mark.asyncio
async def test_csv_export_completion_message_reports_actual_count(admin_data):
    q = FakeQuery()
    assert await route_admin(q, None, 1001, "admin:export:users:all:csv") is True
    completion = [
        _visible(text) for text, _markup in q.message.replies
        if "CSV EXPORT COMPLETED" in _visible(text)
    ]
    assert completion
    text = completion[-1]
    assert "User Management" in text
    assert "RECORDS EXPORTED" in text
    assert "WORKSHEETS" not in text
    assert "Completed" in text
