"""Phase 1 final acceptance tests.

Covers the two-panel structure, server-side authorization, IP handling,
admin-to-user communication, Excel exports, document branding, invoices and
payments, emoji consistency, Back navigation and database persistence.
"""
import ast
import io
import pathlib
import re
import zipfile

import pytest

from bot.ui import design
from bot.ui.formatting import plain
from database.db import get_db, now_iso


class _User:
    def __init__(self, uid=1001, username="u"):
        self.id = uid
        self.username = username


class _Message:
    _next_id = 500

    def __init__(self, uid=1001):
        _Message._next_id += 1
        self.message_id = _Message._next_id
        self.chat_id = uid
        self.from_user = _User(uid)
        self.replies = []
        self.edits = []
        self.documents = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        return self

    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        return True

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.documents.append((document, filename))
        return self


class _Query:
    def __init__(self, data, uid=1001):
        self.data = data
        self.from_user = _User(uid)
        self.message = _Message(uid)
        self.answers = []

    async def answer(self, *args, **kwargs):
        self.answers.append((args, kwargs))
        return True

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.message.edits.append((text, reply_markup))
        return self.message

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        return True

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.message.documents.append((document, filename))
        return self.message


class _Context:
    def __init__(self):
        self.user_data = {}


class _Update:
    def __init__(self, data, uid=1001):
        self.callback_query = _Query(data, uid)
        self.effective_user = _User(uid)


def _calls(markup):
    return [
        button.callback_data
        for row in (markup.inline_keyboard if markup else [])
        for button in row
        if button.callback_data
    ]


def _labels(markup):
    return [
        button.text
        for row in (markup.inline_keyboard if markup else [])
        for button in row
    ]


def _text_screen(query):
    parts = list(query.message.replies) + list(query.message.edits)
    return "\n".join(design.unstyle(plain(item[0])) for item in parts)


def _markup_screen(query):
    parts = list(query.message.replies) + list(query.message.edits)
    return parts[-1][1] if parts else None


class _FakeSent:
    def __init__(self, message_id=901):
        self.message_id = message_id


class _FakeBot:
    def __init__(self, fail_times=0):
        self.fail_times = fail_times
        self.sent = []
        self.photos = []
        self.docs = []

    async def send_message(self, chat_id, text, **kwargs):
        if self.fail_times > 0:
            self.fail_times -= 1
            raise RuntimeError("Telegram unavailable")
        self.sent.append((chat_id, text))
        return _FakeSent(901)

    async def send_photo(self, chat_id, photo=None, caption=None, **kwargs):
        if self.fail_times > 0:
            self.fail_times -= 1
            raise RuntimeError("Telegram unavailable")
        self.photos.append((chat_id, photo, caption))
        return _FakeSent(902)

    async def send_document(self, chat_id, document=None, filename=None,
                            caption=None, **kwargs):
        if self.fail_times > 0:
            self.fail_times -= 1
            raise RuntimeError("Telegram unavailable")
        self.docs.append((chat_id, document, filename, caption))
        return _FakeSent(903)


async def _approved_user(tg_id, username, display_name=None):
    from security.auth import create_user, set_user_state
    await create_user(tg_id, username=username, display_name=display_name or username)
    await set_user_state(tg_id, "APPROVED", actor_id=1001, reason="test")


# 1-4: Panels, access and server-side authorization ---------------------------

def test_exactly_two_main_panels_and_role_entries():
    from bot.handlers.start import panel_text
    from bot.keyboards.user_kb import main_panel_kb, user_main_menu, full_user_menu
    from bot.keyboards.admin_kb import admin_main_menu, admin_full_menu

    ordinary = _calls(main_panel_kb(False, approved=True))
    assert ordinary == ["user:menu", "admin:menu"]
    pending = _calls(main_panel_kb(False, approved=False))
    assert "user:menu" in pending and "admin:menu" in pending
    assert "access:request" in pending
    admin = _labels(main_panel_kb(True, approved=True))
    assert any("User Panel" in label for label in admin)
    assert any("Admin Panel" in label for label in admin)
    assert not any("Full" in label and "Menu" in label for label in admin)

    # The rebuilt full user menu is not a third panel: it is the six user
    # areas, and its Notifications button is the new screen.
    main_calls = _calls(user_main_menu(admin=False))
    assert not any("notif:" in str(call) for call in main_calls)
    full_calls = _calls(full_user_menu())
    assert "v3:notif:all:1" in full_calls
    for expected in ("v3:acct", "v3:import", "v3:help", "v3:req:new", "v3:inv:all:1"):
        assert expected in full_calls, expected
    assert "notif:ALL" not in full_calls
    assert "admin:menu" not in main_calls
    assert "admin:menu" in _calls(user_main_menu(admin=True))
    assert "user:menu" in _calls(admin_main_menu())
    admin_full_calls = _calls(admin_full_menu())
    assert "notif:ALL" in admin_full_calls or "v3:notif:all:1" in admin_full_calls

    user_header = design.unstyle(plain(panel_text(False)))
    admin_header = design.unstyle(plain(panel_text(True)))
    assert "👤 USER PANEL" in user_header
    assert "USER ACCESS" in user_header
    assert "CONTROL CENTER" not in user_header
    assert "👑 ADMIN PANEL" in admin_header
    assert "ADMIN CONTROL CENTER" in admin_header


@pytest.mark.asyncio
async def test_ordinary_user_only_reaches_user_panel_and_admin_is_denied():
    from bot.handlers.callbacks import callback_router
    await _approved_user(5001, "ordinary_user")

    update = _Update("user:menu", 5001)
    context = _Context()
    await callback_router(update, context)
    calls = _calls(_markup_screen(update.callback_query))
    assert "user:host_scanner" in calls
    assert not any(value.startswith("admin:") for value in calls)

    for forged in (
        "admin:menu", "admin:full", "admin:users", "admin:invoices",
        "admin:inv:list", "admin:msg:history", "admin:registry",
    ):
        update = _Update(forged, 5001)
        await callback_router(update, _Context())
        text = _text_screen(update.callback_query)
        assert "Administrators only. You do not have permission to access this section." in text, forged
        assert "⛔" in text or "⚠️" in text, forged
        calls = _calls(_markup_screen(update.callback_query))
        assert not any(value.startswith("admin:") for value in calls)
        assert not any(value.startswith("v3:admin") for value in calls)


@pytest.mark.asyncio
async def test_administrator_can_enter_both_panels_and_panel_context_is_kept():
    from bot.handlers.callbacks import callback_router
    from bot.menu_v3.router import menu_v3_router

    def latest(query):
        parts = list(query.message.replies) + list(query.message.edits)
        return design.unstyle(plain(parts[-1][0])) if parts else ""

    context = _Context()

    update = _Update("user:menu", 1001)
    await callback_router(update, context)
    text = latest(update.callback_query)
    assert "USER ACCESS" in text and "CONTROL CENTER" not in text
    calls = _calls(_markup_screen(update.callback_query))
    assert "user:host_scanner" in calls and "admin:menu" in calls

    update = _Update("admin:menu", 1001)
    await callback_router(update, context)
    text = latest(update.callback_query)
    assert "ADMIN CONTROL CENTER" in text.upper()
    calls = _calls(_markup_screen(update.callback_query))
    for expected in ("v3:admin:ov", "v3:admin:sys", "v3:admin:inv", "v3:back", "v3:admin"):
        assert expected in calls, expected
    # The global Main Dashboard button is an allowed exception on admin screens.
    assert not any(value.startswith("user:") and value != "user:menu" for value in calls)

    # Back from a new admin submenu returns to the Admin Panel menu.
    update = _Update("v3:admin:sys", 1001)
    await menu_v3_router(update, context)
    assert "SYSTEM ADMINISTRATION" in latest(update.callback_query).upper()
    update = _Update("v3:back", 1001)
    await menu_v3_router(update, context)
    assert "ADMIN CONTROL CENTER" in latest(update.callback_query).upper()
    calls = _calls(_markup_screen(update.callback_query))
    assert "v3:admin:inv" in calls

    # The administrator can also open the new user menu, which offers the
    # Admin Panel switch only because the server sees an administrator.
    update = _Update("v3:menu", 1001)
    await menu_v3_router(update, context)
    assert "MAIN MENU" in latest(update.callback_query).upper()
    calls = _calls(_markup_screen(update.callback_query))
    assert "v3:acct" in calls and "v3:admin" in calls


# 5-7: IP handling, imports and dispatch --------------------------------------

def test_ipv4_ipv6_are_accepted_in_discovery_and_host_workflows():
    from bot.handlers import discover_ops
    from intelligence.realtime import validate_target

    for value in ("203.0.113.7", "2001:db8::1"):
        assert discover_ops._clean_target(value) == value
        assert discover_ops._is_ip_host(value) is True
        ok, host, _error = validate_target(value)
        assert ok is True
        assert host == value
    assert discover_ops._clean_target("https://Login.Example.com/path") == "login.example.com"
    assert discover_ops._is_ip_host("example.com") is False
    assert discover_ops._clean_target("not a host!!") is None
    assert discover_ops._clean_target("bad..domain") is None


@pytest.mark.asyncio
async def test_ip_addresses_import_through_txt_csv_and_route_by_module():
    from bot import importing
    await _approved_user(5010, "importer")

    # Host module: pasted lines, TXT and CSV all accept IPv4 and IPv6.
    for filename, raw in (
        ("pasted", b"203.0.113.10\n2001:db8::5\n"),
        ("hosts.txt", b"203.0.113.11\n2001:db8::6\nbad host!!\n"),
        ("hosts.csv", b"target\n203.0.113.12\n2001:db8::7\n"),
    ):
        record = await importing.run_import(5010, "hosts", filename, raw)
        targets, _ = await importing.accepted_targets(record["import_id"], 5010)
        assert "203.0.113." in targets[0]
        assert ":" in targets[1] or targets[1].startswith("2001")
        assert all(item["validation_status"] != "REJECTED" for item in record["items"][:2])

    # Discovery module accepts IPs and explains that DNS enumeration does not apply.
    disc = await importing.run_import(
        5010, "discovery", "discovery.csv",
        b"target\nExample.com\n203.0.113.20\n2001:db8::20\nExample.com\n",
    )
    statuses = [item["validation_status"] for item in disc["items"]]
    assert statuses == ["VALID", "VALID", "VALID", "DUPLICATE"]
    messages = " ".join(item["validation_message"] or "" for item in disc["items"])
    assert "DNS subdomain enumeration is not applicable" in messages
    targets, _ = await importing.accepted_targets(disc["import_id"], 5010)
    assert targets == ["example.com", "203.0.113.20", "2001:db8::20"]
    assert await importing.accepted_targets(disc["import_id"], 2002) == ([], None)


@pytest.mark.asyncio
async def test_discovery_routes_ip_target_to_host_intelligence(monkeypatch):
    from bot.handlers import discover_ops
    from bot.handlers import scan_run

    seen = []

    async def fake_scan(update, context, target, mode, categories, **kwargs):
        seen.append({"target": target, "mode": mode})
        return {"status": "SUCCESS", "job_id": "SCAN-ip", "target": target}

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    message = _Message(1001)
    update = type("IPUpdate", (), {
        "effective_user": _User(1001, "owner"),
        "effective_message": message,
        "message": message,
    })()
    result = await discover_ops.run_discovery(update, None, "2001:db8::9")
    assert seen and seen[0]["target"] == "2001:db8::9" and seen[0]["mode"] == "auto"
    assert result["ip_target"] is True
    shown = design.unstyle(plain(message.replies[0][0]))
    assert "original input" in shown.lower() and "2001:db8::9" in shown
    assert "not applicable" in shown.lower()
    assert "running the ip/host intelligence scanner" in shown.lower()


# 8-9: Admin-to-user communication -------------------------------------------

@pytest.mark.asyncio
async def test_admin_delivers_text_photo_document_report_and_retries_failed():
    from bot.handlers import admin_messages as am
    from bot.scan_cache import store_scan

    db = await get_db()
    await _approved_user(7101, "recipient_one", "Recipient One")

    # Search finds the registered recipient by username and Telegram ID.
    by_name = await am.search_users("recipient_one")
    by_id = await am.search_users("7101")
    assert any(row["telegram_id"] == 7101 for row in by_name)
    assert any(row["telegram_id"] == 7101 for row in by_id)

    class Doc:
        def __init__(self, file_id, file_name):
            self.file_id = file_id
            self.file_name = file_name

    bot = _FakeBot()
    text = await am.deliver_text(bot, 1001, 7101, "Account update for you")
    assert text["ok"] is True and bot.sent[0][0] == 7101
    photo = await am.deliver_document(
        bot, 1001, 7101, Doc("photo-1", "image.jpg"),
        caption="Photo caption", is_photo=True,
    )
    assert photo["ok"] is True and bot.photos[0][1] == "photo-1"
    document = await am.deliver_document(
        bot, 1001, 7101, Doc("doc-1", "notice.pdf"), caption="Document caption",
    )
    assert document["ok"] is True and bot.docs[0][1] == "doc-1"

    scan = {
        "host": "target.example", "target": "target.example", "status": "SUCCESS",
        "timestamp": now_iso(), "dns": {}, "http": {}, "ip": None, "errors": [],
    }
    await db.insert("scan_jobs", {
        "job_id": "SCAN-admfinal", "user_telegram_id": 7101,
        "scan_type": "HOST_SCAN", "target": "target.example",
        "status": "COMPLETED", "created_at": now_iso(), "finished_at": now_iso(),
    })
    store_scan("SCAN-admfinal", "HOST_SCAN", scan, report_text="report",
               summary="summary", user_id=7101)
    report = await am.deliver_report(
        bot, 1001, 7101, "SCAN-admfinal", caption="Your scan report",
    )
    assert report["ok"] is True
    assert bot.docs[-1][0] == 7101
    assert bot.docs[-1][2] == "SCAN-admfinal.pdf"
    assert "Your scan report" in bot.docs[-1][3]

    # A report owned by another user is never sent to this recipient.
    other_scan = dict(scan, host="other.example", target="other.example")
    await db.insert("scan_jobs", {
        "job_id": "SCAN-otherowner", "user_telegram_id": 7999,
        "scan_type": "HOST_SCAN", "target": "other.example",
        "status": "COMPLETED", "created_at": now_iso(), "finished_at": now_iso(),
    })
    store_scan("SCAN-otherowner", "HOST_SCAN", other_scan, report_text="other",
               summary="other", user_id=7999)
    denied = await am.deliver_report(bot, 1001, 7101, "SCAN-otherowner")
    assert denied["ok"] is False

    # Failed delivery is recorded and can be retried with the same row.
    failing = _FakeBot(fail_times=1)
    failed = await am.deliver_text(failing, 1001, 7101, "Retry this message")
    assert failed["ok"] is False
    row = await db.fetchone(
        "SELECT * FROM admin_messages WHERE delivery_id=?", (failed["delivery_id"],),
    )
    assert row["status"] == "FAILED" and row["attempts"] == 1
    retried = await am.retry_delivery(_FakeBot(), failed["delivery_id"])
    assert retried["ok"] is True
    row = await db.fetchone(
        "SELECT * FROM admin_messages WHERE delivery_id=?", (failed["delivery_id"],),
    )
    assert row["status"] == "DELIVERED" and row["attempts"] == 2
    assert row["telegram_message_id"] == 901

    rows, page, pages, total, _status = await am.delivery_history(1)
    ids = {item["delivery_id"]: item for item in rows}
    assert text["delivery_id"] in ids and document["delivery_id"] in ids
    stored = ids[text["delivery_id"]]
    assert stored["admin_telegram_id"] == 1001
    assert stored["recipient_telegram_id"] == 7101
    assert "Account update for you" in stored["message_text"]
    assert stored["telegram_message_id"] == 901
    assert stored["created_at"]

    # Sender/receiver permissions: an ordinary user cannot message users.
    await _approved_user(7102, "not_admin")
    assert await am.can_message_users(7102) is False
    assert await am.can_message_users(1001) is True

    # Delivery history screen shows both delivered and failed rows.
    q = _Query("admin:msg:history", 1001)
    await am.show_admin_delivery_history(q, 1)
    screen = _text_screen(q)
    assert "DELIVERY HISTORY" in screen
    assert "Telegram accepted" in screen and "not a read receipt" in screen
    assert "telegram message id" in screen.lower()


# 10-11: Excel exports and universal document branding -----------------------

def _sample_scan():
    return {
        "host": "example.com", "target": "example.com", "ip": "203.0.113.5",
        "status": "SUCCESS", "timestamp": "2026-12-15T10:00:00Z",
        "dns": {"A": {"values": ["203.0.113.5"], "error": None}},
        "http": {"http_status": 200, "https_status": 200,
                 "final_url": "https://example.com/", "errors": []},
        "ip_intel": {}, "coverage": {}, "errors": [],
    }


def _xlsx_text(data):
    archive = zipfile.ZipFile(io.BytesIO(data))
    names = archive.namelist()
    workbook = archive.read("xl/workbook.xml").decode("utf-8")
    first = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
    all_xml = "\n".join(
        archive.read(name).decode("utf-8", "ignore")
        for name in names if name.startswith("xl/worksheets/")
    )
    return archive, names, workbook, first, all_xml


def test_excel_workbooks_are_valid_and_branding_is_separate_from_data():
    from reports.xlsx_report import (
        discovery_xlsx, history_xlsx, host_scan_xlsx, image_scan_xlsx,
    )
    owner = {"telegram_id": 8001, "username": "owner_one", "display_name": "Owner One"}
    payload = {
        "job_id": "SCAN-disc", "domain": "example.com",
        "discovery": {"candidates": [
            {"host": "www.example.com", "status": "OK", "sources": ["crtsh"],
             "addresses": ["203.0.113.5"], "kind": "subdomain", "priority": True},
        ]},
    }
    image = {
        "image_scan_id": "IMG-1", "filename": "shot.png",
        "targets": [{"target_number": 1, "normalized": "example.com",
                     "original": "Example.com", "host_type": "DOMAIN",
                     "root_domain": "example.com", "confidence": 0.99,
                     "validation": "VALID", "classification": "PUBLIC",
                     "selected": True, "occurrences": []}],
        "links": [],
    }
    workbooks = [
        ("host", host_scan_xlsx(_sample_scan(), job_id="SCAN-h", owner=owner)),
        ("discovery", discovery_xlsx(payload, owner=owner)),
        ("image", image_scan_xlsx(image, owner=owner)),
        ("history", history_xlsx([{
            "ref": "SCAN-h", "kind": "Host Scanner", "target": "example.com",
            "status": "SUCCESS", "created_at": "2026-12-15T10:00:00Z",
        }], owner=owner)),
    ]
    for name, data in workbooks:
        assert data[:2] == b"PK", name
        archive, names, workbook, first, all_xml = _xlsx_text(data)
        assert "[Content_Types].xml" in names and "xl/workbook.xml" in names
        assert archive.testzip() is None
        assert "<sheet " in workbook
        if name == "discovery":
            # The discovery workbook uses the agreed six data worksheets.
            for sheet_name in ("Overview", "Verified Hosts", "Priority Hosts",
                               "Unverified Hosts", "Rejected Hosts", "Metadata"):
                assert sheet_name in workbook, sheet_name
            assert "<autoFilter " in all_xml
            assert "state=\"frozen\"" in all_xml
            metadata = archive.read("xl/worksheets/sheet6.xml").decode("utf-8")
            for expected in ("DEIZZEN HOSTINTEL", "POWERED BY DEIZZEN 001", "011 448 9522"):
                assert expected in metadata, expected
            assert "DEIZZEN HOSTINTEL" not in archive.read("xl/worksheets/sheet2.xml").decode("utf-8")
            continue
        worksheet_names = [
            item for item in re.findall(r'<sheet name="([^"]+)"', workbook)
        ]
        if name == "host":
            # Approved host export: one clean sheet, no branding or Metadata.
            assert worksheet_names == ["Host Scan"], worksheet_names
            registry_sheet = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
            assert "No." in registry_sheet and "Host" in registry_sheet
            assert "DEIZZEN HOSTINTEL" not in registry_sheet
            assert "<autoFilter " in registry_sheet and 'state="frozen"' in registry_sheet
            continue
        # Operational workbooks hold data first and branding on Metadata last.
        assert worksheet_names[-1] == "Metadata", (name, worksheet_names)
        metadata = archive.read(
            "xl/worksheets/sheet%d.xml" % len(worksheet_names)
        ).decode("utf-8")
        for expected in (
            "DEIZZEN HOSTINTEL", "POWERED BY DEIZZEN 001", "Prepared by",
            "DEIZZEN", "011 448 9522", "@deizzen", "@deizzen001",
            "@owner_one (ID 8001)",
        ):
            assert expected in metadata, (name, expected)
        assert "DOCUMENT INFORMATION" not in all_xml
        # Data sheets exist and carry a real header row without branding rows.
        assert len([n for n in names if n.startswith("xl/worksheets/")]) >= 2
        data_sheet = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
        assert "<sheetData>" in data_sheet
        assert "DEIZZEN HOSTINTEL" not in data_sheet


def test_owner_identity_and_contact_branding_on_csv_txt_and_pdf():
    from reports.csv_report import host_scan_csv
    from reports.pdf_report import host_scan_pdf
    from reports.branding import append_branding

    owner = {"telegram_id": 8001, "username": "real_owner"}
    scan = _sample_scan()
    csv_doc = host_scan_csv(scan, job_id="SCAN-brand", owner=owner)
    assert csv_doc.startswith(b"\xef\xbb\xbf")
    csv_text = csv_doc.decode("utf-8-sig")
    assert csv_text.splitlines()[0].startswith("No.,Host,")
    assert "DEIZZEN HOSTINTEL" not in csv_text
    assert "POWERED BY DEIZZEN 001" not in csv_text
    pdf = host_scan_pdf(scan, job_id="SCAN-brand", owner=owner)
    assert pdf[:4] == b"%PDF"
    txt = append_branding("Body data example.com", owner=owner, report_type="Host Scanner")
    expected_text = (
        "DEIZZEN HOSTINTEL", "POWERED BY DEIZZEN 001", "Prepared by",
        "DEIZZEN", "011 448 9522", "@deizzen", "@deizzen001",
        "@real_owner (ID 8001)",
    )
    for expected in expected_text:
        assert expected in txt
    for expected in (
        b"DEIZZEN HOSTINTEL", b"POWERED BY DEIZZEN 001", b"Prepared by: DEIZZEN",
        b"011 448 9522", b"@deizzen", b"@deizzen001", b"real_owner", b"8001",
    ):
        assert expected in pdf
    assert "example.com" in csv_text and "Body data example.com" in txt


# 12-15: Invoices, numbering, calculations, payments and proof verification ---

def test_invoice_calculation_rules_and_status_transitions():
    from billing import invoices as inv

    totals = inv.calculate_totals(
        [
            {"description": "Host scan", "quantity": 2, "unit_price": 25.5},
            {"description": "Report PDF", "quantity": 1, "unit_price": 10},
        ],
        discount_type="PERCENT", discount_value=10, tax_rate=5,
    )
    assert totals["subtotal"] == 61.0
    assert totals["discount_amount"] == 6.1
    assert totals["tax_amount"] == 2.75
    assert totals["total"] == 57.65
    assert totals["items"][0]["line_total"] == 51.0
    assert inv.calculate_totals(
        [{"description": "A", "quantity": 1, "unit_price": 100}],
        discount_type="FIXED", discount_value=20, tax_rate=0,
    )["total"] == 80.0
    with pytest.raises(inv.InvoiceError):
        inv.calculate_totals([{"description": "A", "quantity": 0, "unit_price": 1}])
    with pytest.raises(inv.InvoiceError):
        inv.calculate_totals(
            [{"description": "A", "quantity": 1, "unit_price": 10}],
            discount_type="FIXED", discount_value=20,
        )
    assert inv.derive_status(
        inv.UNPAID, 0, 100, 100, "2020-01-01", today=__import__("datetime").date(2026, 1, 1),
    ) == inv.OVERDUE
    assert inv.derive_status(inv.UNPAID, 40, 100, 60, "2030-01-01") == inv.PARTIALLY_PAID
    assert inv.derive_status(inv.UNPAID, 100, 100, 0, "2030-01-01") == inv.PAID
    assert inv.derive_status(inv.CANCELLED, 100, 100, 0, "2030-01-01") == inv.CANCELLED


@pytest.mark.asyncio
async def test_invoice_creation_numbering_pdf_access_and_audit_trail():
    from billing import invoices as inv
    await _approved_user(8101, "invoice_customer", "Invoice Customer")
    await _approved_user(8102, "other_customer", "Other Customer")

    draft = await inv.create_draft(
        8101, 8888,
        [{"description": "Host scan", "quantity": 1, "unit_price": 30}],
        currency="USD", issue_date="2026-12-15", due_date="2026-12-30",
    )
    assert draft["status"] == inv.DRAFT
    assert draft["invoice_number"] is None
    # Drafts are hidden from users, including the customer.
    assert await inv.get_invoice_for_user(draft["invoice_id"], 8101) is None
    with pytest.raises(inv.InvoiceError):
        await inv.record_payment(draft["invoice_id"], 10, 1001)

    issued = await inv.issue_invoice(draft["invoice_id"], 1001)
    assert issued["status"] == inv.UNPAID
    assert issued["invoice_number"].startswith("INV-2026-")
    second_draft = await inv.create_draft(
        8101, 8888,
        [{"description": "Report", "quantity": 1, "unit_price": 15}],
        currency="USD", issue_date="2026-12-15", due_date="2026-12-30",
    )
    second = await inv.issue_invoice(second_draft["invoice_id"], 1001)
    assert second["invoice_number"] != issued["invoice_number"]
    with pytest.raises(inv.InvoiceError):
        await inv.issue_invoice(draft["invoice_id"], 1001)

    # User ownership checks.
    own = await inv.get_invoice_for_user(issued["invoice_id"], 8101)
    assert own and own["invoice_number"] == issued["invoice_number"]
    assert await inv.get_invoice_for_user(issued["invoice_id"], 8102) is None
    listed, page, pages, total = await inv.list_user_invoices(8101)
    assert listed and any(row["invoice_id"] == issued["invoice_id"] for row in listed)
    assert await inv.list_user_invoices(8102) == ([], 1, 1, 0)

    # Invoice text and PDF carry required branding/contact and real customer.
    text = inv.invoice_txt(own, owner={"telegram_id": 8101, "username": "invoice_customer"})
    for expected in (
        "DEIZZEN HOSTINTEL", "POWERED BY DEIZZEN 001", "Prepared by", "DEIZZEN",
        "011 448 9522", "@deizzen", "@deizzen001", issued["invoice_number"],
        "invoice_customer", "30.0",
    ):
        assert expected in text
    pdf = await inv.build_invoice_pdf(own)
    assert pdf[:4] == b"%PDF"
    assert len(pdf) > 500

    # Audit trail records draft, issue and cancellation.
    events = [event["event_type"] for event in (await inv.load_invoice(draft["invoice_id"]))["events"]]
    assert events[:2] == ["draft_created", "issued"]
    cancelled = await inv.cancel_invoice(second["invoice_id"], 1001, reason="duplicate")
    assert cancelled["status"] == inv.CANCELLED
    events = [event["event_type"] for event in cancelled["events"]]
    assert "cancelled" in events
    with pytest.raises(inv.InvoiceError):
        await inv.record_payment(second["invoice_id"], 1, 1001)

    # Payment-info command stores administrator supplied details only.
    from bot.handlers.invoice_ops import set_payment_info_command
    message = _Message(1001)
    update = type("CmdUpdate", (), {
        "effective_user": _User(1001), "message": message,
        "effective_message": message,
    })()
    context = type("CmdContext", (), {"args": ["Method: Bank transfer", "Account: 0000"]})()
    await set_payment_info_command(update, context)
    assert any("Payment" in design.unstyle(plain(item[0])) for item in message.replies)
    # A non-administrator cannot set payment information.
    await _approved_user(8103, "not_admin_inv")
    denied_message = _Message(8103)
    denied_update = type("CmdUpdate", (), {
        "effective_user": _User(8103), "message": denied_message,
        "effective_message": denied_message,
    })()
    await set_payment_info_command(denied_update, type("CmdContext", (), {"args": ["X"]})())
    assert any("administrator" in design.unstyle(plain(item[0])).lower()
               for item in denied_message.replies)


@pytest.mark.asyncio
async def test_partial_payments_proof_review_and_permissions():
    from billing import invoices as inv
    await _approved_user(8201, "payer", "Payer")
    await _approved_user(8202, "other_payer", "Other Payer")

    draft = await inv.create_draft(
        8201, 8888,
        [{"description": "Service", "quantity": 1, "unit_price": 100}],
        currency="USD", issue_date="2026-12-15", due_date="2026-12-30",
    )
    issued = await inv.issue_invoice(draft["invoice_id"], 1001)
    invoice_id = issued["invoice_id"]

    partial = await inv.record_payment(invoice_id, 40, 1001, method="Cash", reference="R1")
    assert partial["status"] == inv.PARTIALLY_PAID
    assert partial["amount_paid"] == 40.0 and partial["balance"] == 60.0
    assert inv.STATUS_LABELS[partial["status"]] == "Partially Paid"
    with pytest.raises(inv.InvoiceError):
        await inv.record_payment(invoice_id, 61, 1001)

    # Submitting proof never changes paid amount or status on its own.
    proof_invoice = await inv.submit_payment_proof(
        invoice_id, 8201, 60, reference="BANK-REF", note="Sent",
        proof_text="Transfer screenshot", proof_file_id="file-proof-1",
    )
    assert proof_invoice["status"] == inv.PARTIALLY_PAID
    assert proof_invoice["amount_paid"] == 40.0
    assert proof_invoice["balance"] == 60.0
    pending = await inv.pending_proofs()
    mine = [row for row in pending if row["invoice_id"] == invoice_id]
    assert len(mine) == 1
    payment_id = mine[0]["payment_id"]

    # Non-owner cannot submit proof; non-admin cannot review.
    from bot.handlers.callbacks import callback_router
    from bot.menu_v3.router import dispatch_v3, handle_legacy_callback
    with pytest.raises(inv.InvoiceError):
        await inv.submit_payment_proof(invoice_id, 8202, 10, proof_text="stolen")
    denied = _Update("admin:inv:proof:approve:%s" % payment_id, 8202)
    await callback_router(denied, _Context())
    denied_text = _text_screen(denied.callback_query).lower()
    assert "administrators only" in denied_text
    assert "administrator" in denied_text
    # Still pending and unpaid after the denied attempt.
    stored = await inv.load_invoice(invoice_id)
    assert stored["status"] == inv.PARTIALLY_PAID and stored["amount_paid"] == 40.0

    # Rejecting a proof preserves payment history and does not mark paid.
    rejected = await inv.review_payment_proof(payment_id, 1001, False, note="unclear")
    assert rejected["status"] == inv.PARTIALLY_PAID
    assert rejected["amount_paid"] == 40.0
    statuses = [row["status"] for row in rejected["payments"]]
    assert statuses == ["RECORDED", "REJECTED"]

    # A fresh proof approved by an administrator completes the invoice.
    await inv.submit_payment_proof(invoice_id, 8201, 60, reference="BANK-REF-2", proof_text="clear")
    pending = await inv.pending_proofs()
    payment_id = next(row["payment_id"] for row in pending if row["invoice_id"] == invoice_id)
    approved = await inv.review_payment_proof(payment_id, 1001, True, note="verified")
    assert approved["status"] == inv.PAID
    assert approved["amount_paid"] == 100.0 and approved["balance"] == 0.0
    assert inv.STATUS_LABELS[approved["status"]] == "Paid"
    assert len(approved["payments"]) == 3
    with pytest.raises(inv.InvoiceError):
        await inv.review_payment_proof(payment_id, 1001, True)
    with pytest.raises(inv.InvoiceError):
        await inv.cancel_invoice(invoice_id, 1001)

    # User PDF/view callbacks in menu v3 enforce ownership.
    owner_q = _Query("v3:inv:pdf:%s" % invoice_id, 8201)
    await dispatch_v3(owner_q, _Context(), 8201, "v3:inv:pdf:%s" % invoice_id)
    assert owner_q.message.documents and owner_q.message.documents[0][0][:4] == b"%PDF"
    stranger_q = _Query("v3:inv:view:%s" % invoice_id, 8202)
    await dispatch_v3(stranger_q, _Context(), 8202, "v3:inv:view:%s" % invoice_id)
    assert "does not belong" in _text_screen(stranger_q)
    stranger_pdf = _Query("v3:inv:pdf:%s" % invoice_id, 8202)
    await dispatch_v3(stranger_pdf, _Context(), 8202, "v3:inv:pdf:%s" % invoice_id)
    assert "does not belong" in _text_screen(stranger_pdf)
    assert not stranger_pdf.message.documents
    # A button in an old invoice message maps to the same owned PDF screen.
    alias_q = _Query("invoice:pdf:%s" % invoice_id, 8201)
    assert await handle_legacy_callback(alias_q, _Context(), 8201, "invoice:pdf:%s" % invoice_id)
    assert alias_q.message.documents and alias_q.message.documents[0][0][:4] == b"%PDF"


# 16: Emoji consistency ------------------------------------------------------

def test_every_static_and_primary_menu_button_has_a_leading_emoji():
    from bot.keyboards.user_kb import user_main_menu, main_panel_kb, scan_mode_kb, full_user_menu
    from bot.keyboards.admin_kb import admin_main_menu, admin_full_menu
    from bot.keyboards.image_kb import image_menu_kb, image_result_kb
    from bot.keyboards.scan_nav_kb import scan_result_menu
    from bot.menu_v3.user import import_menu_kb
    from bot.menu_v3.common import has_emoji

    root = pathlib.Path(__file__).resolve().parents[1] / "bot"
    offenders = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call)
                    and getattr(node.func, "id", None) == "InlineKeyboardButton"
                    and node.args):
                continue
            arg = node.args[0]
            value = None
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                value = arg.value
            elif isinstance(arg, ast.JoinedStr) and arg.values:
                first = arg.values[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    value = first.value.split("{", 1)[0]
            elif (isinstance(arg, ast.BinOp) and isinstance(arg.left, ast.Constant)
                  and isinstance(arg.left.value, str)):
                value = arg.left.value
            if value and value.strip() and value.strip()[0].isalnum():
                offenders.append("%s:%d %r" % (path.name, node.lineno, value))
    assert offenders == []

    markups = (
        main_panel_kb(True, True), main_panel_kb(False, True),
        user_main_menu(admin=True), admin_main_menu(), admin_full_menu(),
        scan_mode_kb(), scan_result_menu("SCAN-e", "HOST_SCAN"),
        image_menu_kb(), image_result_kb({"image_scan_id": "IMG-e", "targets": []}),
        import_menu_kb(), full_user_menu(),
    )
    for markup in markups:
        for label in _labels(markup):
            assert label.strip() and has_emoji(label), label


# 17: Back navigation and callback correctness -------------------------------

@pytest.mark.asyncio
async def test_back_navigation_stack_walks_levels_and_falls_back_to_dashboard():
    from bot.menu_v3.router import menu_v3_router
    await _approved_user(8301, "nav_user")
    context = _Context()

    def latest(query):
        parts = list(query.message.replies) + list(query.message.edits)
        return design.unstyle(plain(parts[-1][0])) if parts else ""

    update = _Update("v3:menu", 8301)
    await menu_v3_router(update, context)  # stack: [v3:menu]
    assert "MAIN MENU" in latest(update.callback_query).upper()
    update = _Update("v3:acct", 8301)
    await menu_v3_router(update, context)  # stack: [v3:menu, v3:acct]
    assert "MY ACCOUNT" in latest(update.callback_query).upper()
    update = _Update("v3:acct:reports:1", 8301)
    await menu_v3_router(update, context)  # stack: [..., v3:acct:reports:1]
    assert "ALL REPORTS" in latest(update.callback_query).upper()

    update = _Update("v3:back", 8301)
    await menu_v3_router(update, context)
    assert "MY ACCOUNT" in latest(update.callback_query).upper()
    assert "v3:acct:reports:1" in _calls(_markup_screen(update.callback_query))

    update = _Update("v3:back", 8301)
    await menu_v3_router(update, context)
    assert "MAIN MENU" in latest(update.callback_query).upper()
    assert "v3:acct" in _calls(_markup_screen(update.callback_query))

    # Back at the menu root falls back safely to the same menu, never admin.
    update = _Update("v3:back", 8301)
    await menu_v3_router(update, context)
    assert "MAIN MENU" in latest(update.callback_query).upper()
    root_calls = _calls(_markup_screen(update.callback_query))
    assert "v3:acct" in root_calls
    assert not any(value.startswith(("admin:", "v3:admin")) for value in root_calls)

    # Repeating the same screen does not grow the Back stack.
    update = _Update("v3:acct", 8301)
    await menu_v3_router(update, context)
    update = _Update("v3:acct", 8301)
    await menu_v3_router(update, context)
    update = _Update("v3:back", 8301)
    await menu_v3_router(update, context)
    assert "MAIN MENU" in latest(update.callback_query).upper()


@pytest.mark.asyncio
async def test_every_core_screen_exposes_back_section_and_dashboard_controls():
    from bot.keyboards.user_kb import back_to_user_menu, scan_mode_kb, full_user_menu
    from bot.keyboards.admin_kb import back_to_admin_menu
    from bot.keyboards.scan_nav_kb import scan_result_menu, section_nav
    from bot.keyboards.image_kb import image_menu_kb, image_targets_kb
    from bot.menu_v3.common import has_emoji
    from bot.menu_v3.router import dispatch_v3
    from bot.menu_v3.user import import_menu_kb

    for markup in (
        back_to_user_menu(), scan_mode_kb(), back_to_admin_menu(),
        scan_result_menu("SCAN-n", "HOST_SCAN"), section_nav("SCAN-n", "dns"),
        image_menu_kb(),
    ):
        labels = _labels(markup)
        assert any(label.endswith(" Back") for label in labels), labels
        assert "↩️ Back to Section" in labels or any("Back to Section" in label for label in labels), labels
        assert "🏠 Back to Main Dashboard" in labels, labels

    # Submenu-level screens use the standard Back to Submenu label too.
    targets_labels = _labels(image_targets_kb(
        {"image_scan_id": "IMG-n", "targets": []},
    ))
    assert "↩️ Back to Image Scanner" in targets_labels
    assert "🏠 Main Dashboard" in targets_labels
    from bot.keyboards.image_kb import image_target_kb
    detail = image_target_kb(
        {"image_scan_id": "IMG-n", "targets": []},
        {"target_number": 1, "normalized": "example.com", "selected": True},
    )
    assert "↩️ Back to Extracted Targets" in _labels(detail)

    # Discovery candidate detail: Back, Back to Submenu, Back to Section, Dashboard.
    from bot.handlers import discover_ops
    candidate = discover_ops._detail_menu({"job_id": "SCAN-nav"}, 1, "verified", 1)
    candidate_labels = _labels(candidate)
    assert "↩️ Back" in candidate_labels
    assert "↩️ Back to Submenu" in candidate_labels
    assert "↩️ Back to Section" in candidate_labels
    assert "🏠 Back to Main Dashboard" in candidate_labels
    # Discovery menus carry Back plus the section/dashboard controls.
    menu_labels = _labels(discover_ops._dashboard_menu({"job_id": "SCAN-nav"}))
    assert "↩️ Back" in menu_labels
    assert "↩️ Back to Section" in menu_labels
    assert "🏠 Back to Main Dashboard" in menu_labels

    # Rebuilt menu v3 screens end with Back | Menu on every inner screen.
    ctx = _Context()
    for data in ("v3:menu", "v3:acct", "v3:import", "v3:help",
                 "v3:req:open:1", "v3:inv:all:1", "v3:acct:profile",
                 "v3:acct:settings", "v3:help:commands", "v3:admin",
                 "v3:admin:sys", "v3:admin:inv", "v3:admin:msg"):
        update = _Update(data, 1001)
        await dispatch_v3(update.callback_query, ctx, 1001, data)
        markup = _markup_screen(update.callback_query)
        assert markup is not None, data
        labels = _labels(markup)
        assert labels[-3:-1] == ["⬅️ Back", "📂 Menu"]
        assert "Main Dashboard" in labels[-1], (data, labels)
        assert all(1 <= len(row) <= 2 for row in markup.inline_keyboard), data
        for label in labels:
            assert has_emoji(label), (data, label)
    for markup in (import_menu_kb(), full_user_menu()):
        assert _labels(markup)[-3:-1] == ["⬅️ Back", "📂 Menu"]
        assert "Main Dashboard" in _labels(markup)[-1]


# 18: Existing scan functionality and database persistence -------------------

@pytest.mark.asyncio
async def test_existing_scan_persistence_exports_and_schema_survive_reinit():
    from bot.report_export import build_scan_export
    from bot.scan_cache import store_scan
    from bot import importing
    from bot.handlers import admin_messages as am
    from billing import invoices as inv

    db = await get_db()
    await _approved_user(8401, "persist_user", "Persist User")
    scan = _sample_scan()
    store_scan("SCAN-persist", "HOST_SCAN", scan, report_text="persist body",
               summary="summary", user_id=8401)
    await db.insert("scan_jobs", {
        "job_id": "SCAN-persist", "user_telegram_id": 8401,
        "scan_type": "HOST_SCAN", "target": "example.com",
        "status": "COMPLETED", "created_at": now_iso(), "finished_at": now_iso(),
    })
    for fmt in ("pdf", "csv", "xlsx"):
        doc, filename, _text = await build_scan_export(
            "SCAN-persist", fmt,
            cached={"kind": "HOST_SCAN", "user_id": 8401, "result": scan},
        )
        assert filename == "SCAN-persist.%s" % fmt and len(doc) > 100
        if fmt == "xlsx":
            archive = zipfile.ZipFile(io.BytesIO(doc))
            assert archive.testzip() is None
            assert "xl/workbook.xml" in archive.namelist()
        if fmt == "pdf":
            assert doc[:4] == b"%PDF"

    record = await importing.run_import(
        8401, "hosts", "hosts.txt", b"example.com\n203.0.113.77\n",
    )
    await am.record_delivery(
        1001, 8401, message_text="persist message", status="DELIVERED",
        telegram_message_id=1234,
    )
    draft = await inv.create_draft(
        8401, 8888, [{"description": "Persist item", "quantity": 1, "unit_price": 10}],
        currency="USD", issue_date="2026-12-15", due_date="2026-12-30",
    )
    await inv.issue_invoice(draft["invoice_id"], 1001)

    # Re-running schema/migrations keeps all existing rows untouched.
    await db.init_schema()
    assert (await db.fetchone(
        "SELECT target FROM scan_jobs WHERE job_id=?", ("SCAN-persist",),
    ))["target"] == "example.com"
    assert (await db.fetchone(
        "SELECT import_id FROM import_records WHERE import_id=?",
        (record["import_id"],),
    ))["import_id"] == record["import_id"]
    assert await db.fetchone(
        "SELECT delivery_id FROM admin_messages WHERE telegram_message_id=?", (1234,),
    )
    kept = await inv.load_invoice(draft["invoice_id"])
    assert kept and kept["invoice_number"].startswith("INV-")
    for table in ("invoices", "invoice_items", "invoice_payments", "invoice_events"):
        assert await db.fetchone("SELECT COUNT(*) c FROM %s" % table)
