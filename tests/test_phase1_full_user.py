"""Phase 1 Full User acceptance regressions."""
import csv
import io

import pytest

from bot.ui import design
from bot.ui.formatting import plain
from database.db import get_db, now_iso


class _User:
    def __init__(self, uid=1001, username="alice"):
        self.id = uid
        self.username = username
        self.first_name = "Alice"


class _Message:
    def __init__(self, uid=1001, username="alice"):
        self.chat_id = uid
        self.replies = []
        self.edits = []
        self.documents = []
        self.from_user = _User(uid, username)
        self.text = ""

    async def reply_text(self, text, **kwargs):
        self.replies.append((text, kwargs))
        return self

    async def edit_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self

    async def edit_message_reply_markup(self, reply_markup=None):
        return True

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.documents.append((document, filename))
        return self

    async def edit_message_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self


class _Query:
    def __init__(self, uid=1001, username="alice", data=""):
        self.from_user = _User(uid, username)
        self.message = _Message(uid, username)
        self.data = data
        self.edits = []
        self.answers = []

    async def answer(self, *args, **kwargs):
        self.answers.append((args, kwargs))
        return True

    async def edit_message_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self.message

    async def edit_message_reply_markup(self, reply_markup=None):
        return True


def _callbacks(markup):
    return [
        button.callback_data for row in markup.inline_keyboard
        for button in row if button.callback_data
    ]


def _labels(markup):
    return [button.text for row in markup.inline_keyboard for button in row]


def _last_screen(q):
    if q.message.replies:
        return q.message.replies[-1]
    return q.edits[-1]


# --- Dashboard, navigation, emoji --------------------------------------------

def test_main_dashboard_has_every_full_user_area_once():
    from bot.keyboards.user_kb import user_main_menu, full_user_menu
    calls = _callbacks(user_main_menu())
    # Four primary tools in order, then one secondary Menu entry.
    assert calls == ["user:image", "user:host_scanner", "user:discovery",
                     "user:ws", "user:usermenu"]
    menu_calls = _callbacks(full_user_menu())
    for expected in (
        "user:account", "notif:ALL", "import:menu",
        "user:help", "request:send", "user:invoices",
    ):
        assert expected in menu_calls
    assert menu_calls.count("user:account") == 1
    assert menu_calls.count("import:menu") == 1
    assert "user:history" not in menu_calls and "user:reports" not in menu_calls
    # Every action carries a meaningful leading emoji.
    for label in _labels(user_main_menu()) + _labels(full_user_menu()):
        assert not label[0].isalnum(), label


def test_standard_navigation_labels_on_core_keyboards():
    from bot.keyboards.user_kb import back_to_user_menu, scan_mode_kb, main_panel_kb
    from bot.keyboards.scan_nav_kb import scan_result_menu, section_nav
    from bot.keyboards.image_kb import image_menu_kb, image_cancelled_kb
    from bot.handlers.import_ops import import_menu_kb, import_module_kb
    from bot.keyboards.admin_kb import back_to_admin_menu
    for markup in (
        back_to_user_menu(), scan_mode_kb(), scan_result_menu("SCAN-a", "HOST_SCAN"),
        section_nav("SCAN-a", "dns"), image_menu_kb(), image_cancelled_kb(),
        import_menu_kb(), import_module_kb("hosts"), back_to_admin_menu(),
    ):
        labels = _labels(markup)
        assert "↩️ Back to Section" in labels, labels
        assert "🏠 Back to Main Dashboard" in labels, labels
    assert "notif:MENU" not in _callbacks(main_panel_kb())
    assert all(
        not label[0].isalnum()
        for markup in (import_menu_kb(), import_module_kb("hosts"), image_menu_kb())
        for label in _labels(markup)
    )


def test_dead_host_keeps_report_and_user_actions_only():
    from bot.keyboards.scan_nav_kb import scan_result_menu
    calls = _callbacks(scan_result_menu("SCAN-dead", "HOST_SCAN", dead=True))
    assert "scanview:SCAN-dead:full" in calls
    assert "export:SCAN-dead:menu" in calls
    assert "scan_discover:SCAN-dead" in calls
    assert "user:usermenu" in calls
    assert "user:menu" in calls
    assert not any(section in value for value in calls for section in (":dns", ":ip", ":tech", ":http", ":tls"))


# --- Custom scan category selection ------------------------------------------

def test_custom_scan_uses_only_selected_categories():
    from bot.handlers.scan_run import scan_options
    only_dns = scan_options("custom", ["dns"])
    assert only_dns == {
        "dns": True, "http": False, "ip": False, "server": False,
        "ports": False, "subdomains": False,
    }
    mixed = scan_options("custom", ["http", "server", "ports"])
    assert mixed["http"] and mixed["server"] and mixed["ports"]
    assert not mixed["dns"] and not mixed["ip"] and not mixed["subdomains"]
    auto = scan_options("auto", [])
    assert all(auto.values())
    bulk = scan_options("bulk", [])
    assert all(bulk.values())


# --- Import system ------------------------------------------------------------

@pytest.mark.asyncio
async def test_import_validates_dedupes_persists_and_isolates_users():
    from bot import importing
    raw = (
        b"target\nhttps://Example.com/path\nnot a host!!\nexample.com\n"
        b"203.0.113.7\n"
    )
    record = await importing.run_import(1001, "hosts", "hosts.csv", raw)
    assert record["total_rows"] == 4
    assert record["accepted_rows"] == 2
    assert record["rejected_rows"] == 1
    assert record["duplicate_rows"] == 1
    statuses = [item["validation_status"] for item in record["items"]]
    assert statuses == ["VALID", "REJECTED", "DUPLICATE", "VALID"]
    # Re-importing exact content reuses the stored record.
    again = await importing.run_import(1001, "hosts", "hosts.csv", raw)
    assert again["reused"] is True
    assert again["import_id"] == record["import_id"]
    # The same content for another user is a separate record.
    other = await importing.run_import(2002, "hosts", "hosts.csv", raw)
    assert other["import_id"] != record["import_id"]
    # Ownership isolation.
    assert await importing.load_record(record["import_id"], 2002) is None
    loaded = await importing.load_record(record["import_id"], 1001)
    assert loaded and len(loaded["items"]) == 4
    # Discovery accepts IPv4 as well as names (IPs route to host intelligence);
    # duplicates within the file are separated and malformed rows rejected.
    disc = await importing.run_import(
        1001, "discovery", "domains.txt",
        b"wattex.com\n203.0.113.9\nwattex.com\nbad domain\n",
    )
    disc_statuses = [item["validation_status"] for item in disc["items"]]
    assert disc_statuses == ["VALID", "VALID", "DUPLICATE", "REJECTED"]
    targets, _ = await importing.accepted_targets(disc["import_id"], 1001)
    assert targets == ["wattex.com", "203.0.113.9"]
    assert await importing.accepted_targets(disc["import_id"], 2002) == ([], None)


@pytest.mark.asyncio
async def test_import_empty_or_malformed_file_is_rejected_without_storage():
    from bot import importing
    db = await get_db()
    before = await db.fetchone("SELECT COUNT(*) c FROM import_records")
    before = int((before or {}).get("c") or 0)
    with pytest.raises(importing.ImportValidationError):
        await importing.run_import(1001, "hosts", "empty.txt", b"\n # comment\n")
    with pytest.raises(importing.ImportValidationError):
        await importing.run_import(1001, "hosts", "bin.txt", b"abc\x00def")
    row = await db.fetchone("SELECT COUNT(*) c FROM import_records")
    assert int((row or {}).get("c") or 0) == before


# --- Reports, CSV, branding, owner identity ----------------------------------

@pytest.mark.asyncio
async def test_csv_exports_have_bom_crlf_columns_branding_and_owner():
    from reports.csv_report import host_scan_csv, discovery_csv, image_scan_csv
    owner = {"telegram_id": 1001, "username": "alice"}
    scan = {
        "host": "example.com", "target": "example.com", "status": "SUCCESS",
        "timestamp": "2026-12-15T10:00:00+00:00",
        "dns": {"A": {"values": ["93.184.216.34"], "ttl": 300}},
        "http": {"https_status": 200, "final_url": "https://example.com/"},
        "ip": "93.184.216.34",
    }
    datasets = [
        host_scan_csv(scan, job_id="SCAN-csv1", owner=owner),
        discovery_csv({
            "job_id": "SCAN-disc", "domain": "wattex.com", "status": "COMPLETED",
            "discovery": {"domain": "wattex.com", "candidates": [{
                "host": "www.wattex.com", "status": "LIVE",
                "addresses": ["203.0.113.7"], "sources": ["dns"],
            }], "rejected": []},
        }, owner=owner),
        image_scan_csv({
            "image_scan_id": "IMG-csv1", "filename": "shot.png",
            "status": "COMPLETED", "targets": [{
                "target_number": 1, "normalized": "api.wattex.com",
                "original": "api.wattex.com", "host_type": "SUBDOMAIN",
                "root_domain": "wattex.com", "selected": True,
            }], "links": [],
        }, owner=owner),
    ]
    for index, data in enumerate(datasets):
        assert data.startswith(b"\xef\xbb\xbf")
        assert b"\r\n" in data
        text = data.decode("utf-8-sig")
        rows = list(csv.reader(io.StringIO(text)))
        assert rows and len(rows[0]) >= 3
        # The first row is the actual column header row, not branding rows.
        header = rows[0]
        assert header and all(
            not any(ord(ch) > 127 for ch in cell) for cell in header
        ), header
        joined = "\n".join(" | ".join(row) for row in rows)
        if index == 0:
            # The canonical host CSV is one raw data table with no brand rows.
            assert "DEIZZEN HOSTINTEL" not in joined
            assert "POWERED BY DEIZZEN 001" not in joined
        else:
            assert "DEIZZEN HOSTINTEL" in joined
            assert "POWERED BY DEIZZEN 001" in joined
        # Real data rows are present with the same column count as the header.
        assert len(rows) >= 2
        assert all(len(row) == len(header) for row in rows[1:])


@pytest.mark.asyncio
async def test_pdf_and_txt_branding_include_real_owner_not_admin():
    from reports.pdf_report import host_scan_pdf
    from reports.branding import append_branding
    owner = {"telegram_id": 4242, "username": "real_owner"}
    scan = {
        "host": "brand.example", "target": "brand.example",
        "status": "SUCCESS", "timestamp": "2026-12-15T00:00:00+00:00",
        "dns": {}, "http": {}, "ip": None,
    }
    pdf = host_scan_pdf(scan, job_id="SCAN-brand1", owner=owner)
    for expected in (
        b"POWERED BY DEIZZEN 001", b"Prepared by: DEIZZEN",
        b"011 448 9522", b"@deizzen", b"011 44895 22", b"@deizzen001",
        b"real_owner", b"4242", b"DEIZZEN HOSTINTEL",
    ):
        assert expected in pdf
    txt = append_branding("# report body", owner=owner, report_type="Host Scanner")
    for expected in (
        "DEIZZEN HOSTINTEL", "POWERED BY DEIZZEN 001", "Prepared by: DEIZZEN",
        "011 448 9522", "@deizzen", "@deizzen001", "@real_owner (ID 4242)",
    ):
        assert expected in txt


@pytest.mark.asyncio
async def test_export_builder_uses_scan_owner_identity():
    from bot.report_export import build_scan_export
    from bot.scan_cache import store_scan
    from security.auth import create_user
    await create_user(1001, username="owner_one", display_name="Owner One")
    scan = {
        "host": "owner.example", "target": "owner.example", "status": "SUCCESS",
        "timestamp": "2026-12-15T00:00:00+00:00", "dns": {}, "http": {},
        "ip": None, "errors": [],
    }
    store_scan("SCAN-owner1", "HOST_SCAN", scan, report_text="body",
               summary="summary", user_id=1001)
    doc, filename, text = await build_scan_export(
        "SCAN-owner1", "csv", cached={
            "kind": "HOST_SCAN", "user_id": 1001, "result": scan,
        },
    )
    assert filename == "SCAN-owner1.csv"
    csv_lines = doc.decode("utf-8-sig").splitlines()
    assert csv_lines[0].startswith("No.,Host,")
    assert "owner.example" in csv_lines[1]
    assert b"owner.example" in doc
    assert "owner.example" in text


# --- History, reports, account, help -----------------------------------------

@pytest.mark.asyncio
async def test_history_and_reports_merge_host_and_image_records_per_user():
    from bot.handlers import callbacks
    from image_scanner import store
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": "SCAN-merge1", "user_telegram_id": 1001,
        "scan_type": "HOST_SCAN", "target": "host-a.example",
        "status": "COMPLETED", "created_at": now_iso(), "finished_at": now_iso(),
    })
    await db.insert("scan_jobs", {
        "job_id": "SCAN-other", "user_telegram_id": 9002,
        "scan_type": "HOST_SCAN", "target": "private-other.example",
        "status": "COMPLETED", "created_at": now_iso(), "finished_at": now_iso(),
    })
    image_id = await store.create_scan(1001, "screen.png", "image/png", 20)
    await store.save_targets(image_id, [{
        "original": "wattex.com", "normalized": "wattex.com",
        "host_type": "DOMAIN", "root_domain": "wattex.com", "path": "",
        "confidence": 0.99, "validation": "VALID",
        "classification": "PUBLIC", "selected": True, "occurrences": [],
    }], {"targets": 1, "valid": 1, "roots": 1, "ips": 0})
    await store.update_scan(image_id, status="COMPLETED", finished_at=now_iso())

    q = _Query(1001, "alice")
    await callbacks.show_user_history(q, 1001)
    screen, kwargs = _last_screen(q)
    text = design.unstyle(plain(screen))
    assert "host-a.example" in text
    assert "screen.png (wattex.com)" in text
    assert "IMAGE SCANNER" in text.upper()
    assert "private-other.example" not in text
    calls = _callbacks(kwargs["reply_markup"])
    assert "scanview:SCAN-merge1:menu" in calls
    assert "image:open:%s" % image_id in calls

    q = _Query(1001, "alice")
    await callbacks.show_user_reports(q, 1001)
    screen, kwargs = _last_screen(q)
    text = design.unstyle(plain(screen))
    assert "host-a.example" in text
    assert "screen.png (wattex.com)" in text
    assert "private-other.example" not in text
    calls = _callbacks(kwargs["reply_markup"])
    assert "export:SCAN-merge1:menu" in calls
    assert "image:export:%s:menu" % image_id in calls


@pytest.mark.asyncio
async def test_account_shows_only_own_identity_and_activity():
    from bot.handlers import callbacks
    from security.auth import create_user, set_user_state
    await create_user(8001, username="alice", display_name="Alice")
    await set_user_state(8001, "APPROVED", actor_id=8001, reason="test")
    await create_user(9003, username="bob_secret", display_name="Bob")
    q = _Query(8001, "alice")
    await callbacks.show_account(q, 8001)
    screen, kwargs = _last_screen(q)
    text = design.unstyle(plain(screen))
    assert "ALICE" in text.upper()
    assert "8001" in text
    assert "APPROVED" in text
    assert "bob_secret" not in text
    calls = _callbacks(kwargs["reply_markup"])
    assert "user:reports" in calls and "notif:ALL" in calls
    assert "user:usermenu" in calls and "user:menu" in calls


@pytest.mark.asyncio
async def test_help_shows_correct_telegram_whatsapp_and_call_actions():
    from bot.handlers import callbacks
    q = _Query(1001, "alice")
    await callbacks.show_help(q)
    text = plain(q.message.replies[-1][0]) if q.message.replies else plain(q.edits[-1][0])
    assert "@deizzen" in text
    assert "https://t.me/deizzen" in text
    assert "011 44895 22" in text
    assert "@deizzen001" in text
    assert "011 448 9522" in text
    assert "@dzen" not in text.lower()
    markup = (q.message.replies[-1][1] if q.message.replies else q.edits[-1][1])["reply_markup"]
    urls = [b.url for row in markup.inline_keyboard for b in row if b.url]
    assert "https://t.me/deizzen" in urls
    assert any(url.startswith("https://wa.me/") for url in urls)
    assert not any(url.startswith("tel:") for url in urls)
    assert "011 448 9522" in text


# --- Notifications, admin delivery, schema -----------------------------------

@pytest.mark.asyncio
async def test_lifecycle_notifications_are_user_scoped_and_deduped():
    from notifications import centre
    first = await centre.notify_scan_lifecycle(
        1001, "SCAN-n1", "HOST_SCAN", "n.example", "COMPLETED",
    )
    second = await centre.notify_scan_lifecycle(
        1001, "SCAN-n1", "HOST_SCAN", "n.example", "COMPLETED",
    )
    assert first is True and second is False
    await centre.notify_scan_lifecycle(1001, "SCAN-n2", "HOST_SCAN", "fail.example", "FAILED")
    await centre.notify_image_lifecycle(1001, "IMG-n1", "shot.png", "COMPLETED")
    await centre.notify_image_lifecycle(1001, "IMG-n1", "shot.png", "COMPLETED")
    rows = await centre.list_for(1001)
    assert len(rows) == 3
    assert all(row["owner_telegram_id"] == 1001 for row in rows)
    assert await centre.list_for(2002) == []
    events = {row["event"] for row in rows}
    assert {"scan_completed", "scan_failed", "image_completed"} <= events
    assert await centre.total_unread(1001) == 3
    await centre.mark_read(1001, centre.SYSTEM)
    assert await centre.total_unread(1001) == 0


@pytest.mark.asyncio
async def test_admin_message_permissions_and_delivery_are_recorded(monkeypatch):
    from bot.handlers import admin_messages
    db = await get_db()
    from security.auth import create_user, set_user_state
    await create_user(7001, username="recipient", display_name="Recipient")
    await set_user_state(7001, "APPROVED", actor_id=7001, reason="test")
    await db.insert("administrators", {
        "telegram_id": 7000, "is_primary_owner": 0,
        "permissions": "user_management", "active": 1,
        "appointed_at": now_iso(),
    })
    assert await admin_messages.can_message_users(7000) is True
    assert await admin_messages.can_message_users(7001) is False

    class Sent:
        message_id = 55

    class FakeBot:
        def __init__(self):
            self.sent = []
            self.docs = []

        async def send_message(self, chat_id, text, **kwargs):
            self.sent.append((chat_id, text))
            return Sent()

        async def send_document(self, chat_id, document=None, filename=None, **kwargs):
            self.docs.append((chat_id, document, filename, kwargs))
            return Sent()

    bot = FakeBot()
    result = await admin_messages.deliver_text(bot, 7000, 7001, "Account update")
    assert result["ok"] is True
    assert bot.sent and bot.sent[0][0] == 7001
    assert "Account update" in bot.sent[0][1]
    row = await db.fetchone(
        "SELECT * FROM admin_messages WHERE delivery_id=?", (result["delivery_id"],),
    )
    assert row["admin_telegram_id"] == 7000
    assert row["recipient_telegram_id"] == 7001
    assert row["status"] == "DELIVERED"
    assert row["telegram_message_id"] == 55

    class Doc:
        file_id = "file-1"
        file_name = "invoice.pdf"

    result2 = await admin_messages.deliver_document(
        bot, 7000, 7001, Doc(), caption="Invoice attached",
    )
    assert result2["ok"] is True
    assert bot.docs and bot.docs[0][0] == 7001
    assert "Invoice attached" in bot.docs[0][3]["caption"]

    # Report delivery uses the recipient's stored scan and the real owner.
    from bot.scan_cache import store_scan
    scan = {
        "host": "target.example", "target": "target.example", "status": "SUCCESS",
        "timestamp": now_iso(), "dns": {}, "http": {}, "ip": None, "errors": [],
    }
    await db.insert("scan_jobs", {
        "job_id": "SCAN-admrep", "user_telegram_id": 7001,
        "scan_type": "HOST_SCAN", "target": "target.example",
        "status": "COMPLETED", "created_at": now_iso(), "finished_at": now_iso(),
    })
    store_scan("SCAN-admrep", "HOST_SCAN", scan, report_text="report",
               summary="summary", user_id=7001)
    result3 = await admin_messages.deliver_report(
        bot, 7000, 7001, "SCAN-admrep", caption="Your report is ready",
    )
    assert result3["ok"] is True
    assert bot.docs[-1][2] == "SCAN-admrep.pdf"
    assert "Your report is ready" in bot.docs[-1][3]["caption"]
    from notifications import centre
    rows = await centre.list_for(7001)
    assert any(row["event"] == "admin_message" for row in rows)


@pytest.mark.asyncio
async def test_new_tables_migration_preserves_existing_rows():
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": "SCAN-preserve", "user_telegram_id": 1001,
        "scan_type": "HOST_SCAN", "target": "keep.example",
        "status": "COMPLETED", "created_at": now_iso(), "finished_at": now_iso(),
    })
    await db.insert("import_records", {
        "import_id": "IMP-keep000001", "user_telegram_id": 1001,
        "module": "HOST_SCAN", "content_hash": "hash-keep",
        "created_at": now_iso(),
    })
    await db.insert("admin_messages", {
        "delivery_id": "MSG-keep000001", "admin_telegram_id": 1001,
        "recipient_telegram_id": 2002, "status": "DELIVERED",
        "created_at": now_iso(),
    })
    # Re-running the schema and lightweight migrations must keep old rows.
    await db.init_schema()
    assert await db.fetchone(
        "SELECT target FROM scan_jobs WHERE job_id=?", ("SCAN-preserve",),
    )
    assert await db.fetchone(
        "SELECT import_id FROM import_records WHERE import_id=?", ("IMP-keep000001",),
    )
    assert await db.fetchone(
        "SELECT delivery_id FROM admin_messages WHERE delivery_id=?", ("MSG-keep000001",),
    )
