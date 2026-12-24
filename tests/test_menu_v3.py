"""Acceptance tests for the rebuilt menu system (menu v3)."""
import sqlite3

import pytest

from database.db import Database, get_db, now_iso
from bot.menu_v3.common import has_emoji
from bot.keyboards import layout
from bot.ui.formatting import plain


class _User:
    def __init__(self, uid=5005, username="alice"):
        self.id = uid
        self.username = username
        self.first_name = "Alice"


class _Message:
    def __init__(self, uid=5005, username="alice"):
        self.chat_id = uid
        self.message_id = 10
        self.replies = []
        self.edits = []
        self.documents = []
        self.text = ""
        self.from_user = _User(uid, username)

    async def reply_text(self, text, **kwargs):
        self.replies.append((text, kwargs))
        return self

    async def edit_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self

    async def edit_message_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self

    async def edit_message_reply_markup(self, reply_markup=None):
        return True

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.documents.append((document, filename, kwargs))
        return self


class _Query:
    def __init__(self, uid=5005, username="alice", data=""):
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


class _Bot:
    def __init__(self):
        self.sent = []

    async def send_message(self, chat_id=None, text=None, **kwargs):
        self.sent.append((chat_id, text, kwargs))
        return _Message(chat_id or 0)


class _Context:
    def __init__(self, uid=5005):
        self.user_data = {}
        self.bot = _Bot()


class _Update:
    def __init__(self, text="", uid=5005, username="alice"):
        self.effective_user = _User(uid, username)
        self.message = _Message(uid, username)
        self.message.text = text
        self.effective_message = self.message


def _buttons(markup):
    return [b for row in markup.inline_keyboard for b in row]


def _calls(markup):
    return [b.callback_data for b in _buttons(markup)]


def _labels(markup):
    return [b.text for b in _buttons(markup)]


def _text(q):
    raw = q.edits[-1][0] if q.edits else (
        q.message.replies[-1][0] if q.message.replies else "")
    return plain(raw)


def _markup(q):
    if q.edits:
        return q.edits[-1][1].get("reply_markup")
    if q.message.replies:
        return q.message.replies[-1][1].get("reply_markup")
    return None


def _assert_screen_rules(q):
    markup = _markup(q)
    assert markup is not None
    rows = markup.inline_keyboard
    assert len(rows) >= 2, _labels(markup)
    assert rows[-2][0].text == "⬅️ Back" and rows[-2][1].text == "📂 Menu", _labels(markup)
    assert "Main Dashboard" in rows[-1][0].text, _labels(markup)
    for row in rows:
        assert 1 <= len(row) <= 2, [[b.text for b in r] for r in rows]
    for label in _labels(markup):
        assert has_emoji(label), label


async def _user(uid=5005, username="alice", state="APPROVED"):
    db = await get_db()
    await db.execute("DELETE FROM users WHERE telegram_id=?", (uid,))
    await db.insert("users", {
        "telegram_id": uid, "username": username, "display_name": "Alice",
        "state": state, "created_at": now_iso(), "updated_at": now_iso(),
    })
    return uid


async def _scan(uid=5005, job_id="JOB-0001", target="example.com",
                scan_type="HOST_SCAN", status="COMPLETED", created_at=None,
                result=None):
    import json
    db = await get_db()
    created = created_at or now_iso()
    await db.insert("scan_jobs", {
        "job_id": job_id, "user_telegram_id": uid, "scan_type": scan_type,
        "target": target, "status": status, "created_at": created,
        "finished_at": created,
        "result_json": json.dumps(result or {}),
    })
    return job_id


async def _notif(uid, event, subject, detail, category="SYSTEM", **extra):
    db = await get_db()
    row = {
        "owner_telegram_id": uid, "category": category, "event": event,
        "subject": subject, "detail": detail, "created_at": now_iso(),
    }
    row.update(extra)
    await db.insert("notifications", row)


# --- User menu and Account --------------------------------------------------

async def test_user_menu_has_six_area_buttons_two_per_row_and_emojis():
    from bot.menu_v3.user import screen_user_menu
    q = _Query(data="v3:menu")
    await screen_user_menu(q, _Context(), 5005)
    markup = _markup(q)
    calls = _calls(markup)
    assert calls[:-3] == [
        "v3:acct", "v3:notif:all:1", "v3:import", "v3:help",
        "v3:req:new", "v3:inv:all:1",
    ]
    _assert_screen_rules(q)
    assert "MAIN MENU" in _text(q)


async def test_account_screen_counts_and_buttons():
    from bot.menu_v3.router import dispatch_v3
    await _user()
    await _scan(job_id="JOB-1", status="COMPLETED")
    await _scan(job_id="JOB-2", target="two.example", status="PARTIAL")
    q = _Query(data="v3:acct")
    await dispatch_v3(q, _Context(), 5005, "v3:acct")
    text = _text(q)
    assert "MY ACCOUNT" in text
    assert "Scans" in text and "This week" in text
    assert "Hosts" in text and "Images" in text
    assert "Active" in text
    calls = _calls(_markup(q))
    for expected in ("v3:acct:latest", "v3:acct:days:7:1", "v3:acct:days:30:1",
                     "v3:acct:reports:1", "v3:acct:profile", "v3:acct:settings"):
        assert expected in calls
    _assert_screen_rules(q)


async def test_latest_scan_empty_state_has_next_action():
    from bot.menu_v3.router import dispatch_v3
    await _user()
    q = _Query(data="v3:acct:latest")
    await dispatch_v3(q, _Context(), 5005, "v3:acct:latest")
    assert "No Scans Yet" in _text(q)
    assert "user:host_scanner" in _calls(_markup(q))
    _assert_screen_rules(q)


async def test_scan_card_shows_real_values_and_download_buttons():
    from bot.menu_v3.router import dispatch_v3
    await _user()
    await _scan(job_id="JOB-1", status="COMPLETED", result={
        "target": "example.com", "ip": "203.0.113.10",
        "http": {"https_status": 200, "server_header": "nginx"},
    })
    q = _Query(data="v3:acct:card:JOB-1")
    await dispatch_v3(q, _Context(), 5005, "v3:acct:card:JOB-1")
    text = _text(q)
    assert "Host" in text
    assert "example.com" in text
    assert "203.0.113.10" in text
    assert "200 OK" in text
    assert "nginx" in text
    calls = _calls(_markup(q))
    assert "export:JOB-1:pdf" in calls and "export:JOB-1:xlsx" in calls
    assert "export:JOB-1:csv" in calls and "v3:acct:again:JOB-1" in calls
    _assert_screen_rules(q)


async def test_scan_card_hides_downloads_for_failed_scan():
    from bot.menu_v3.router import dispatch_v3
    await _user()
    await _scan(job_id="JOB-F", status="FAILED")
    q = _Query(data="v3:acct:card:JOB-F")
    await dispatch_v3(q, _Context(), 5005, "v3:acct:card:JOB-F")
    calls = _calls(_markup(q))
    assert not any(c.startswith("export:JOB-F") for c in calls)
    assert "v3:acct:again:JOB-F" in calls


async def test_scan_card_is_ownership_checked():
    from bot.menu_v3.router import dispatch_v3
    await _scan(uid=7007, job_id="JOB-OTHER", status="COMPLETED")
    q = _Query(uid=5005, data="v3:acct:card:JOB-OTHER")
    await dispatch_v3(q, _Context(), 5005, "v3:acct:card:JOB-OTHER")
    assert "Scan Not Found" in _text(q)


async def test_last_7_days_groups_by_day_and_paginates_five_per_page():
    from bot.menu_v3.router import dispatch_v3
    from datetime import datetime, timezone
    await _user()
    now = datetime.now(timezone.utc).isoformat()
    for i in range(7):
        await _scan(job_id="JOB-D%d" % i, target="h%d.example" % i,
                    created_at=now)
    q = _Query(data="v3:acct:days:7:1")
    await dispatch_v3(q, _Context(), 5005, "v3:acct:days:7:1")
    markup = _markup(q)
    assert len([b for b in _buttons(markup) if b.callback_data.startswith("v3:acct:card:")]) == 5
    assert "Next ▶️" in _labels(markup) and "◀️ Prev" not in _labels(markup)
    assert "TODAY" in _text(q)
    _assert_screen_rules(q)


async def test_reports_show_one_row_per_root_domain_or_ip():
    from bot.menu_v3.router import dispatch_v3
    await _user()
    await _scan(job_id="JOB-1", target="https://safaricom.co.ke/a")
    await _scan(job_id="JOB-2", target="www.safaricom.co.ke")
    await _scan(job_id="JOB-3", target="203.0.113.9")
    q = _Query(data="v3:acct:reports:1")
    await dispatch_v3(q, _Context(), 5005, "v3:acct:reports:1")
    text = _text(q)
    assert "safaricom.co.ke" in text
    assert "203.0.113.9" in text
    root_buttons = [b for b in _buttons(_markup(q)) if b.callback_data.startswith("v3:acct:t:")]
    assert len(root_buttons) == 2
    calls = _calls(_markup(q))
    assert "v3:acct:images:1" in calls and "v3:acct:search" in calls
    _assert_screen_rules(q)


async def test_target_screen_shows_only_scan_types_that_exist_and_opens_card():
    from bot.menu_v3.router import dispatch_v3
    from bot.menu_v3.common import encode
    await _user()
    await _scan(job_id="JOB-H", target="example.com", scan_type="HOST_SCAN")
    await _scan(job_id="JOB-P", target="example.com", scan_type="PORT_SCAN")
    q = _Query(data="v3:acct:t:x")
    ctx = _Context()
    await dispatch_v3(q, ctx, 5005, "v3:acct:t:%s" % encode("example.com"))
    calls = _calls(_markup(q))
    assert any(":HOST_SCAN:" in c for c in calls)
    assert any(":PORT_SCAN:" in c for c in calls)
    assert not any(":SNI_SCAN:" in c or ":WS_TEST:" in c for c in calls)
    assert "Subdomains" not in _text(q)
    q2 = _Query(data="v3:acct:type")
    await dispatch_v3(q2, ctx, 5005, "v3:acct:type:%s:HOST_SCAN:1" % encode("example.com"))
    assert "example.com" in _text(q2) and "Host" in _text(q2)


async def test_profile_and_settings_toggle_and_timezone():
    from bot.menu_v3.router import dispatch_v3
    from bot.menu_v3 import flows
    await _user()
    q = _Query(data="v3:acct:profile")
    await dispatch_v3(q, _Context(), 5005, "v3:acct:profile")
    text = _text(q)
    for expected in ("Name", "Username", "Telegram ID", "Status", "Joined", "Last seen"):
        assert expected in text
    q2 = _Query(data="v3:acct:settings")
    ctx = _Context()
    await dispatch_v3(q2, ctx, 5005, "v3:acct:settings")
    assert "Alerts" in _text(q2) and "🟢 On" in _text(q2)
    q3 = _Query(data="v3:acct:alerts")
    await dispatch_v3(q3, ctx, 5005, "v3:acct:alerts")
    assert "Alerts" in _text(q3) and "🔴 Off" in _text(q3)
    ctx.user_data["v3_flow"] = {"kind": "tz"}
    upd = _Update(text="Africa/Nairobi")
    assert await flows.handle_text(upd, ctx, "Africa/Nairobi")
    assert "TIMEZONE SAVED" in upd.message.replies[-1][0]
    ctx.user_data["v3_flow"] = {"kind": "tz"}
    upd2 = _Update(text="Bad/Zone")
    await flows.handle_text(upd2, ctx, "Bad/Zone")
    assert "INVALID TIMEZONE" in upd2.message.replies[-1][0]


# --- Notifications ----------------------------------------------------------

async def test_notifications_dedupe_group_filters_view_dismiss_and_readall():
    from bot.menu_v3.router import dispatch_v3
    from bot.menu_v3.common import encode
    await _user()
    await _notif(5005, "discovery_completed", "safaricom.co.ke",
                 "7 live of 56", category="DISCOVERY_UPDATES", ref_type="scan",
                 ref_id="JOB-D", dedupe_key="discovery:JOB-D")
    await _notif(5005, "host_registered", "a.example", "scan 1", ref_type="scan",
                 ref_id="JOB-H")
    await _notif(5005, "host_registered", "b.example", "scan 1", ref_type="scan",
                 ref_id="JOB-H")
    await _notif(5005, "request_answered", "Request REQ-1", "done",
                 category="USER_REQUESTS", ref_type="request", ref_id="REQ-1")
    await _notif(5005, "invoice_issued", "INV-1", "USD 25", ref_type="invoice",
                 ref_id="INV-1")
    q = _Query(data="v3:notif:all:1")
    ctx = _Context()
    await dispatch_v3(q, ctx, 5005, "v3:notif:all:1")
    text = _text(q)
    assert "Unread" in text and "Total" in text
    # Two old per-host rows are grouped into one entry under their scan.
    assert "2 items" in text
    assert "DISCOVERY_UPDATES" not in text or "7 live of 56" in text
    calls = _calls(_markup(q))
    for expected in ("v3:notif:unread:1", "v3:notif:all:1", "v3:notif:scans:1",
                     "v3:notif:requests:1", "v3:notif:invoices:1",
                     "v3:notif:readall"):
        assert expected in calls
    _assert_screen_rules(q)
    # Scans filter only shows scan-related rows.
    q_scans = _Query(data="v3:notif:scans:1")
    await dispatch_v3(q_scans, ctx, 5005, "v3:notif:scans:1")
    scan_text = _text(q_scans)
    assert "safaricom.co.ke" in scan_text and "REQ-1" not in scan_text
    # View marks read and shows Open | Dismiss with Back | Menu last.
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM notifications WHERE owner_telegram_id=5005 AND event='discovery_completed'")
    q_view = _Query(data="v3:notif:view")
    await dispatch_v3(q_view, ctx, 5005, "v3:notif:view:%s:all:1" % row["id"])
    markup = _markup(q_view)
    calls = _calls(markup)
    assert "dscan:JOB-D:menu" in calls
    assert any(c.startswith("v3:notif:dismiss:%s" % row["id"]) for c in calls)
    _assert_screen_rules(q_view)
    row_after = await db.fetchone("SELECT * FROM notifications WHERE id=?", (row["id"],))
    assert row_after["read_at"]
    # Dismiss hides only, does not delete.
    q_dis = _Query(data="v3:notif:dismiss")
    await dispatch_v3(q_dis, ctx, 5005, "v3:notif:dismiss:%s:all:1" % row["id"])
    row_dis = await db.fetchone("SELECT * FROM notifications WHERE id=?", (row["id"],))
    assert row_dis is not None and row_dis["dismissed_at"]
    assert "safaricom.co.ke" not in _text(q_dis)
    # Mark all read clears unread count.
    q_read = _Query(data="v3:notif:readall")
    await dispatch_v3(q_read, ctx, 5005, "v3:notif:readall")
    assert "Unread" in _text(q_read) and "0" in _text(q_read)


async def test_notification_detail_ownership_is_checked():
    from bot.menu_v3.router import dispatch_v3
    await _notif(7007, "scan_completed", "other.example", "done")
    db = await get_db()
    row = await db.fetchone("SELECT * FROM notifications WHERE owner_telegram_id=7007")
    q = _Query(uid=5005, data="v3:notif:view")
    await dispatch_v3(q, _Context(), 5005, "v3:notif:view:%s:all:1" % row["id"])
    assert "Notification Not Found" in _text(q)


# --- Import -----------------------------------------------------------------

async def test_import_menu_preview_confirm_result_cancel_and_limits():
    from bot.menu_v3.router import dispatch_v3
    from bot.menu_v3 import flows
    await _user()
    q = _Query(data="v3:import")
    ctx = _Context()
    await dispatch_v3(q, ctx, 5005, "v3:import")
    calls = _calls(_markup(q))
    for expected in ("v3:import:upload", "v3:import:paste",
                     "v3:import:past:1", "v3:import:help"):
        assert expected in calls
    _assert_screen_rules(q)
    # Paste a list with one duplicate, one invalid and one doubled scheme.
    ctx.user_data["v3_flow"] = {"kind": "import_paste"}
    upd = _Update(text="example.com\nexample.com\nhttps://a.comhttps://a.com\nnot a host!!")
    await flows.handle_text(upd, ctx, upd.message.text)
    reply = upd.message.replies[-1]
    text = reply[0]
    assert "1 valid" in text and "1 duplicates" in text and "2 invalid" in text
    assert "Doubled scheme" in text
    markup = reply[1]["reply_markup"]
    assert layout.is_two_per_row(markup)
    assert "v3:import:confirm" in _calls(markup)
    assert "v3:import:cancel" in _calls(markup)
    q_conf = _Query(data="v3:import:confirm")
    await dispatch_v3(q_conf, ctx, 5005, "v3:import:confirm")
    result_text = _text(q_conf)
    assert "IMPORT COMPLETE" in result_text
    assert "Added: 1" in result_text
    assert "Skipped: 3" in result_text
    calls = _calls(_markup(q_conf))
    assert any(c.startswith("v3:import:scan:IMP-") for c in calls)
    assert "v3:import:past:1" in calls
    _assert_screen_rules(q_conf)
    # Cancel clears a pending import.
    ctx.user_data["v3_flow"] = {"kind": "import_paste"}
    ctx.user_data["v3_import_pending"] = {"module_key": "hosts", "filename": "x", "raw": b"x"}
    q_cancel = _Query(data="v3:import:cancel")
    await dispatch_v3(q_cancel, ctx, 5005, "v3:import:cancel")
    assert "v3_import_pending" not in ctx.user_data
    assert "IMPORT" in _text(q_cancel)
    # Past imports paginates five per page, newest first.
    db = await get_db()
    for i in range(7):
        await db.insert("import_records", {
            "import_id": "IMP-PAST%d" % i, "user_telegram_id": 5005,
            "module": "HOST_SCAN", "content_hash": "h%d" % i,
            "status": "COMPLETED", "total_rows": 1, "accepted_rows": 1,
            "created_at": now_iso(),
        })
    q_past = _Query(data="v3:import:past:1")
    await dispatch_v3(q_past, ctx, 5005, "v3:import:past:1")
    markup = _markup(q_past)
    pages_buttons = [b for b in _buttons(markup) if b.callback_data.startswith("v3:import:rec:")]
    assert len(pages_buttons) == 5
    assert "Next ▶️" in _labels(markup)
    _assert_screen_rules(q_past)


@pytest.mark.asyncio
async def test_import_rejects_doubled_scheme():
    from bot import importing
    preview = await importing.preview_import(
        5005, "hosts", "list.txt", b"https://a.comhttps://a.com\n")
    assert preview["accepted_rows"] == 0 and preview["rejected_rows"] == 1
    message = preview["items"][0]["validation_message"]
    assert "Doubled scheme" in message


# --- Help & Contact ---------------------------------------------------------

async def test_help_menu_contact_phone_no_tel_link_and_report_problem():
    from bot.menu_v3.router import dispatch_v3
    await _user()
    q = _Query(data="v3:help")
    await dispatch_v3(q, _Context(), 5005, "v3:help")
    calls = _calls(_markup(q))
    for expected in ("v3:help:scan", "v3:help:problems", "v3:help:whatsapp",
                     "v3:help:telegram", "v3:help:phone", "v3:help:report"):
        assert expected in calls
    _assert_screen_rules(q)
    q_phone = _Query(data="v3:help:phone")
    await dispatch_v3(q_phone, _Context(), 5005, "v3:help:phone")
    assert "PHONE NUMBER" in _text(q_phone)
    for b in _buttons(_markup(q_phone)):
        assert "tel:" not in str(getattr(b, "url", "") or "")
    q_probs = _Query(data="v3:help:problems")
    await dispatch_v3(q_probs, _Context(), 5005, "v3:help:problems")
    calls = _calls(_markup(q_probs))
    for topic in ("scan", "image", "download", "access"):
        assert "v3:help:problem:%s" % topic in calls
    q_topic = _Query(data="v3:help:problem:download")
    await dispatch_v3(q_topic, _Context(), 5005, "v3:help:problem:download")
    assert "v3:req:new" in _calls(_markup(q_topic))
    # Report a Problem opens Send Request with category TECHNICAL.
    ctx = _Context()
    q_rep = _Query(data="v3:help:report")
    await dispatch_v3(q_rep, ctx, 5005, "v3:help:report")
    assert ctx.user_data["v3_flow"]["category"] == "TECHNICAL"
    assert ctx.user_data["v3_flow"]["step"] == "subject"


# --- Send Request -----------------------------------------------------------

async def test_request_categories_preview_send_and_admin_alert():
    from bot.menu_v3.router import dispatch_v3
    from bot.menu_v3 import flows
    await _user()
    ctx = _Context()
    q = _Query(data="v3:req:new")
    await dispatch_v3(q, ctx, 5005, "v3:req:new")
    calls = _calls(_markup(q))
    assert len([c for c in calls if c.startswith("v3:req:cat:")]) == 10
    assert "v3:req:cat:TECHNICAL" in calls
    _assert_screen_rules(q)
    q_cat = _Query(data="v3:req:cat:TECHNICAL")
    await dispatch_v3(q_cat, ctx, 5005, "v3:req:cat:TECHNICAL")
    assert ctx.user_data["v3_flow"]["step"] == "subject"
    upd = _Update(text="Download not opening")
    await flows.handle_text(upd, ctx, "Download not opening")
    assert ctx.user_data["v3_flow"]["step"] == "description"
    upd2 = _Update(text="The PDF button does nothing for JOB-1.")
    await flows.handle_text(upd2, ctx, upd2.message.text)
    assert ctx.user_data["v3_flow"]["step"] == "reference"
    q_skip = _Query(data="v3:req:skipref")
    await dispatch_v3(q_skip, ctx, 5005, "v3:req:skipref")
    text = _text(q_skip)
    assert "REQUEST PREVIEW" in text and "TECHNICAL" in text and "Download not opening" in text
    calls = _calls(_markup(q_skip))
    assert "v3:req:send" in calls and "v3:req:edit" in calls and "v3:req:cancel" in calls
    _assert_screen_rules(q_skip)
    q_send = _Query(data="v3:req:send")
    await dispatch_v3(q_send, ctx, 5005, "v3:req:send")
    assert "Request sent" in _text(q_send)
    db = await get_db()
    row = await db.fetchone("SELECT * FROM user_requests WHERE user_telegram_id=5005")
    assert row and row["category"] == "TECHNICAL" and row["status"] == "PENDING"
    # Admin got a request notification.
    admin_notif = await db.fetchone(
        "SELECT * FROM notifications WHERE event='request_received' AND owner_telegram_id=1001")
    assert admin_notif and row["request_id"] in (admin_notif.get("subject") or "")


async def test_request_lists_filters_pagination_ownership_and_empty_state():
    from bot.menu_v3.router import dispatch_v3
    await _user()
    db = await get_db()
    for i in range(6):
        await db.insert("user_requests", {
            "request_id": "REQ-T%d" % i, "user_telegram_id": 5005,
            "category": "GENERAL", "subject": "Topic %d" % i,
            "description": "Body %d" % i, "status": "PENDING" if i % 2 else "RESOLVED",
            "created_at": now_iso(), "updated_at": now_iso(),
        })
    await db.insert("user_requests", {
        "request_id": "REQ-OTHER", "user_telegram_id": 7007, "category": "GENERAL",
        "subject": "Other", "description": "Other", "status": "PENDING",
        "created_at": now_iso(), "updated_at": now_iso(),
    })
    q = _Query(data="v3:req:open:1")
    await dispatch_v3(q, _Context(), 5005, "v3:req:open:1")
    text = _text(q)
    assert "REQ-OTHER" not in text
    assert "REQ-T1" in text and "REQ-T5" in text
    q_all = _Query(data="v3:req:all:1")
    await dispatch_v3(q_all, _Context(), 5005, "v3:req:all:1")
    assert "Next ▶️" in _labels(_markup(q_all))
    _assert_screen_rules(q)
    q_res = _Query(data="v3:req:resolved:1")
    await dispatch_v3(q_res, _Context(), 5005, "v3:req:resolved:1")
    assert "REQ-T0" in _text(q_res) and "REQ-T1" not in _text(q_res).replace("REQ-T0", "")
    q_view = _Query(data="v3:req:view")
    await dispatch_v3(q_view, _Context(), 5005, "v3:req:view:REQ-OTHER")
    assert "Request Not Found" in _text(q_view)
    q_empty = _Query(uid=9999, data="v3:req:open:1")
    await dispatch_v3(q_empty, _Context(), 9999, "v3:req:open:1")
    assert "No requests in this view" in _text(q_empty)
    assert "v3:req:new" in _calls(_markup(q_empty))
    _assert_screen_rules(q_empty)


# --- My Invoices ------------------------------------------------------------

async def _invoice(uid=5005, invoice_id="INV-0001", number="INV-2026-0001",
                   status="UNPAID", total=25.0, balance=25.0, issued=True,
                   due_date="2026-12-31"):
    db = await get_db()
    await db.insert("invoices", {
        "invoice_id": invoice_id, "invoice_number": number,
        "customer_telegram_id": uid, "created_by": 1001, "status": status,
        "currency": "USD", "issue_date": "2026-12-01", "due_date": due_date,
        "subtotal": total, "total": total, "amount_paid": 0.0, "balance": balance,
        "created_at": now_iso(), "updated_at": now_iso(),
        "issued_at": now_iso() if issued else None,
    })
    await db.insert("invoice_items", {
        "invoice_id": invoice_id, "line_number": 1, "description": "Host report",
        "quantity": 1, "unit_price": total, "line_total": total,
    })
    return invoice_id


async def test_invoices_filters_hide_drafts_detail_flags_and_howto():
    from bot.menu_v3.router import dispatch_v3
    await _user()
    await _invoice(invoice_id="INV-U1", number="INV-0001", status="UNPAID")
    await _invoice(invoice_id="INV-P1", number="INV-0002", status="PAID",
                   balance=0.0, total=40.0)
    await _invoice(invoice_id="INV-O1", number="INV-0003", status="UNPAID",
                   due_date="2020-01-01")
    await _invoice(invoice_id="INV-D1", number="INV-DRAFT", status="DRAFT",
                   issued=False)
    q = _Query(data="v3:inv:all:1")
    await dispatch_v3(q, _Context(), 5005, "v3:inv:all:1")
    text = _text(q)
    assert "INV-0001" in text and "INV-0002" in text and "INV-0003" in text
    assert "INV-DRAFT" not in text
    calls = _calls(_markup(q))
    for expected in ("v3:inv:unpaid:1", "v3:inv:paid:1", "v3:inv:overdue:1",
                     "v3:inv:all:1"):
        assert expected in calls
    _assert_screen_rules(q)
    q_over = _Query(data="v3:inv:overdue:1")
    await dispatch_v3(q_over, _Context(), 5005, "v3:inv:overdue:1")
    assert "INV-0003" in _text(q_over) and "INV-0001" not in _text(q_over)
    q_view = _Query(data="v3:inv:view")
    await dispatch_v3(q_view, _Context(), 5005, "v3:inv:view:INV-U1")
    text = _text(q_view)
    for expected in ("Items", "Subtotal", "Discount", "Tax", "Total", "Paid",
                     "Balance", "Status", "INV-0001", "25.00"):
        assert expected in text
    calls = _calls(_markup(q_view))
    for expected in ("v3:inv:pdf:INV-U1", "v3:inv:proof:INV-U1",
                     "v3:inv:howto:INV-U1", "v3:inv:ask:INV-U1"):
        assert expected in calls
    _assert_screen_rules(q_view)
    # DRAFT invoices are never visible to users; other users' invoices are denied.
    q_draft = _Query(data="v3:inv:view")
    await dispatch_v3(q_draft, _Context(), 5005, "v3:inv:view:INV-D1")
    assert "Invoice Not Found" in _text(q_draft)
    q_other = _Query(uid=7007, data="v3:inv:view")
    await dispatch_v3(q_other, _Context(7007), 7007, "v3:inv:view:INV-U1")
    assert "Invoice Not Found" in _text(q_other)
    # No payment instructions configured: nothing is invented.
    q_how = _Query(data="v3:inv:howto")
    await dispatch_v3(q_how, _Context(), 5005, "v3:inv:howto:INV-U1")
    assert "No payment instructions have been configured" in _text(q_how)
    # Ask About This starts a request with category INVOICE and the reference.
    ctx = _Context()
    q_ask = _Query(data="v3:inv:ask")
    await dispatch_v3(q_ask, ctx, 5005, "v3:inv:ask:INV-U1")
    assert ctx.user_data["v3_flow"]["category"] == "INVOICE"
    assert ctx.user_data["v3_flow"]["reference"] == "INV-0001"


async def test_payment_proof_flow_keeps_invoice_unpaid_and_alerts_admins():
    from bot.menu_v3.router import dispatch_v3
    from bot.menu_v3 import flows
    await _user()
    await _invoice(invoice_id="INV-U2", number="INV-0004", status="UNPAID")
    ctx = _Context()
    q = _Query(data="v3:inv:proof")
    await dispatch_v3(q, ctx, 5005, "v3:inv:proof:INV-U2")
    assert ctx.user_data["v3_flow"]["step"] == "amount"
    upd = _Update(text="25.00")
    await flows.handle_text(upd, ctx, "25.00")
    assert ctx.user_data["v3_flow"]["step"] == "evidence"
    upd2 = _Update(text="TX-REF-7788")
    await flows.handle_text(upd2, ctx, "TX-REF-7788")
    reply = upd2.message.replies[-1][0]
    assert "UNDER REVIEW" in reply
    db = await get_db()
    payment = await db.fetchone(
        "SELECT * FROM invoice_payments WHERE invoice_id='INV-U2'")
    assert payment and payment["status"] == "PENDING_REVIEW"
    invoice = await db.fetchone("SELECT * FROM invoices WHERE invoice_id='INV-U2'")
    assert invoice["status"] == "UNPAID" and float(invoice["balance"]) == 25.0
    admin_notif = await db.fetchone(
        "SELECT * FROM notifications WHERE event='payment_proof_submitted' "
        "AND owner_telegram_id=1001")
    assert admin_notif


# --- Admin screens ----------------------------------------------------------

async def test_admin_menu_has_all_sections_and_non_admin_is_denied():
    from bot.menu_v3.router import dispatch_v3
    q = _Query(uid=1001, data="v3:admin")
    await dispatch_v3(q, _Context(1001), 1001, "v3:admin")
    calls = _calls(_markup(q))
    for expected in ("v3:admin:ov", "v3:admin:users:pending:1", "v3:admin:regh:1",
                     "v3:admin:scans:running:1", "v3:admin:an:7", "v3:admin:sys",
                     "v3:admin:inv", "v3:admin:msg", "v3:admin:acct",
                     "v3:admin:notif:all:1"):
        assert expected in calls
    _assert_screen_rules(q)
    q_bad = _Query(uid=5005, data="v3:admin")
    await dispatch_v3(q_bad, _Context(5005), 5005, "v3:admin")
    assert "Administrator Only" in _text(q_bad)


async def test_admin_overview_counts_health_and_actions():
    from bot.menu_v3.router import dispatch_v3
    await _user(5005)
    await _scan(uid=5005, job_id="JOB-T", status="COMPLETED")
    db = await get_db()
    await db.insert("user_requests", {
        "request_id": "REQ-OV", "user_telegram_id": 5005, "category": "GENERAL",
        "subject": "Open", "description": "Open", "status": "PENDING",
        "created_at": now_iso(), "updated_at": now_iso(),
    })
    q = _Query(uid=1001, data="v3:admin:ov")
    await dispatch_v3(q, _Context(1001), 1001, "v3:admin:ov")
    text = _text(q)
    for expected in ("Users:", "Scans today: 1", "Open requests: 1",
                     "Proofs waiting:", "System health:"):
        assert expected in text
    _assert_screen_rules(q)


async def test_admin_users_list_card_search_approve_with_confirmation():
    from bot.menu_v3.router import dispatch_v3
    from bot.menu_v3 import flows
    await _user(6006, "bob", state="PENDING")
    ctx = _Context(1001)
    q = _Query(uid=1001, data="v3:admin:users:pending:1")
    await dispatch_v3(q, ctx, 1001, "v3:admin:users:pending:1")
    calls = _calls(_markup(q))
    for expected in ("v3:admin:users:pending:1", "v3:admin:users:approved:1",
                     "v3:admin:users:blocked:1", "v3:admin:usearch"):
        assert expected in calls
    assert "v3:admin:user:6006" in calls
    _assert_screen_rules(q)
    q_card = _Query(uid=1001, data="v3:admin:user")
    await dispatch_v3(q_card, ctx, 1001, "v3:admin:user:6006")
    text = _text(q_card)
    for expected in ("Name", "Username", "Telegram ID", "Status", "Scans", "Requests",
                     "Invoices"):
        assert expected in text
    calls = _calls(_markup(q_card))
    assert "v3:admin:uconf:approve:6006" in calls
    assert "v3:admin:uconf:block:6006" in calls
    _assert_screen_rules(q_card)
    q_conf = _Query(uid=1001, data="v3:admin:uconf")
    await dispatch_v3(q_conf, ctx, 1001, "v3:admin:uconf:approve:6006")
    assert "APPROVE USER" in _text(q_conf)
    assert "v3:admin:udoa:approve:6006" in _calls(_markup(q_conf))
    db = await get_db()
    before = await db.fetchone("SELECT state FROM users WHERE telegram_id=6006")
    assert before["state"] == "PENDING"
    q_do = _Query(uid=1001, data="v3:admin:udoa")
    await dispatch_v3(q_do, ctx, 1001, "v3:admin:udoa:approve:6006")
    after = await db.fetchone("SELECT state FROM users WHERE telegram_id=6006")
    assert after["state"] == "APPROVED"
    access_notif = await db.fetchone(
        "SELECT * FROM notifications WHERE owner_telegram_id=6006 AND event='access_change'")
    assert access_notif
    # Search flow
    from bot.menu_v3.router import menu_v3_text_router
    ctx.user_data["v3_flow"] = {"kind": "adm_user_search"}
    upd = _Update(text="bob", uid=1001)
    assert await menu_v3_text_router(upd, ctx, "bob")
    assert "bob" in plain(upd.message.replies[-1][0])


async def test_admin_registry_root_subdomain_detail_filter_search_export():
    from bot.menu_v3.router import dispatch_v3
    from bot.menu_v3 import flows
    db = await get_db()
    for number, host in ((1, "example.com"), (2, "www.example.com"),
                         (3, "other.org")):
        await db.insert("registry_entries", {
            "registry_number": number, "host": host, "resolved_ip": "203.0.113.5",
            "http_status": 200, "https_status": 301, "server_tech": "nginx",
            "classification": "VERIFIED", "verification_status": "VERIFIED",
            "status": "ACTIVE", "last_scan_id": "JOB-REG", "last_scan_type": "HOST_SCAN",
            "last_scan_at": now_iso(), "first_discovered": now_iso(),
            "subdomain_count": 1,
        })
    await db.insert("registry_history", {
        "registry_number": 1, "change_type": "UPDATED", "field_name": "http_status",
        "old_value": "404", "new_value": "200", "changed_at": now_iso(),
    })
    ctx = _Context(1001)
    q = _Query(uid=1001, data="v3:admin:regh:1")
    await dispatch_v3(q, ctx, 1001, "v3:admin:regh:1")
    calls = _calls(_markup(q))
    assert "v3:admin:regsearch" in calls and "v3:admin:regf" in calls
    assert "v3:admin:regexp" in calls
    root_buttons = [c for c in calls if c.startswith("v3:admin:reg:")]
    assert len(root_buttons) == 2
    _assert_screen_rules(q)
    from bot.menu_v3.common import encode
    q_root = _Query(uid=1001, data="v3:admin:reg")
    await dispatch_v3(q_root, ctx, 1001, "v3:admin:reg:%s:1" % encode("example.com"))
    text = _text(q_root)
    assert "example.com" in text and "www.example.com" in text
    assert "v3:admin:host:1" in _calls(_markup(q_root))
    q_host = _Query(uid=1001, data="v3:admin:host")
    await dispatch_v3(q_host, ctx, 1001, "v3:admin:host:1")
    text = _text(q_host)
    for expected in ("HOST DETAIL", "IP:", "DNS:", "HTTP:", "TLS:", "Ports:",
                     "History", "203.0.113.5", "nginx"):
        assert expected in text
    _assert_screen_rules(q_host)
    # Export sends a CSV document.
    q_exp = _Query(uid=1001, data="v3:admin:regexp")
    await dispatch_v3(q_exp, ctx, 1001, "v3:admin:regexp")
    calls = _calls(_markup(q_exp))
    assert "v3:admin:regexp:xlsx" in calls and "v3:admin:regexp:csv" in calls
    q_csv = _Query(uid=1001, data="v3:admin:regexp:csv")
    await dispatch_v3(q_csv, ctx, 1001, "v3:admin:regexp:csv")
    assert q_csv.message.documents
    assert q_csv.message.documents[-1][1] == "host-registry.csv"
    # Filter and search
    q_filter = _Query(uid=1001, data="v3:admin:regf")
    await dispatch_v3(q_filter, ctx, 1001, "v3:admin:regf")
    assert "v3:admin:regf:all" in _calls(_markup(q_filter))
    from bot.menu_v3.router import menu_v3_text_router
    ctx.user_data["v3_flow"] = {"kind": "adm_reg_search"}
    upd = _Update(text="other.org", uid=1001)
    assert await menu_v3_text_router(upd, ctx, "other.org")
    assert "other.org" in plain(upd.message.replies[-1][0])


async def test_admin_scans_filters_and_analytics_export():
    from bot.menu_v3.router import dispatch_v3
    await _user(5005)
    await _scan(uid=5005, job_id="JOB-OK", status="COMPLETED",
                target="ok.example")
    await _scan(uid=5005, job_id="JOB-RUN", status="RUNNING",
                target="run.example")
    await _scan(uid=5005, job_id="JOB-FAIL", status="FAILED",
                target="fail.example")
    ctx = _Context(1001)
    q = _Query(uid=1001, data="v3:admin:scans")
    await dispatch_v3(q, ctx, 1001, "v3:admin:scans:running:1")
    assert "run.example" in _text(q) and "ok.example" not in _text(q)
    for expected in ("v3:admin:scans:running:1", "v3:admin:scans:today:1",
                     "v3:admin:scans:7days:1", "v3:admin:scans:failed:1"):
        assert expected in _calls(_markup(q))
    _assert_screen_rules(q)
    q_fail = _Query(uid=1001, data="v3:admin:scans")
    await dispatch_v3(q_fail, ctx, 1001, "v3:admin:scans:failed:1")
    assert "fail.example" in _text(q_fail)
    q_an = _Query(uid=1001, data="v3:admin:an")
    await dispatch_v3(q_an, ctx, 1001, "v3:admin:an:7")
    text = _text(q_an)
    assert "Last 7 days" in text and "HOST_SCAN" in text and "COMPLETED" in text
    assert "v3:admin:an:30" in _calls(_markup(q_an))
    _assert_screen_rules(q_an)
    q_exp = _Query(uid=1001, data="v3:admin:anexp")
    await dispatch_v3(q_exp, ctx, 1001, "v3:admin:anexp:7")
    assert q_exp.message.documents
    assert q_exp.message.documents[-1][1] == "analytics-7d.csv"
    q_an30 = _Query(uid=1001, data="v3:admin:an")
    await dispatch_v3(q_an30, ctx, 1001, "v3:admin:an:30")
    assert "Last 30 days" in _text(q_an30)


async def test_admin_system_keeps_every_existing_function_and_payment_setting():
    from bot.menu_v3.router import dispatch_v3
    from bot.menu_v3 import flows
    ctx = _Context(1001)
    q = _Query(uid=1001, data="v3:admin:sys")
    await dispatch_v3(q, ctx, 1001, "v3:admin:sys")
    calls = _calls(_markup(q))
    for expected in ("admin:sys:settings", "admin:sys:security", "admin:sys:config:emoji",
                     "admin:sys:providers", "admin:sys:notifications", "admin:sys:ann",
                     "admin:sys:notifpol", "admin:sys:nd:1", "admin:sys:ntpl",
                     "admin:sys:audit:all:1", "admin:sys:db", "admin:sys:backups",
                     "admin:sys:retention", "admin:sys:maintenance", "admin:sys:app",
                     "admin:features", "v3:admin:sys:pay"):
        assert expected in calls, expected
    _assert_screen_rules(q)
    q_pay = _Query(uid=1001, data="v3:admin:sys:pay")
    await dispatch_v3(q_pay, ctx, 1001, "v3:admin:sys:pay")
    assert "Not set" in _text(q_pay)
    q_edit = _Query(uid=1001, data="v3:admin:sys:pay:edit")
    await dispatch_v3(q_edit, ctx, 1001, "v3:admin:sys:pay:edit")
    assert ctx.user_data["v3_flow"]["kind"] == "adm_payment_info"
    upd = _Update(text="Pay to account 12345, reference INV number.", uid=1001)
    await flows.handle_text(upd, ctx, upd.message.text)
    assert "PAYMENT INSTRUCTIONS SAVED" in upd.message.replies[-1][0]
    db = await get_db()
    row = await db.fetchone("SELECT value FROM system_settings WHERE key='payment_instructions'")
    assert "12345" in row["value"]


async def test_admin_invoices_and_messages_submenus_and_request_inbox_reply():
    from bot.menu_v3.router import dispatch_v3
    from bot.menu_v3 import flows
    ctx = _Context(1001)
    q = _Query(uid=1001, data="v3:admin:inv")
    await dispatch_v3(q, ctx, 1001, "v3:admin:inv")
    calls = _calls(_markup(q))
    for expected in ("admin:inv:new", "admin:invx:status:draft:1",
                     "admin:invx:status:unpaid:1", "admin:inv:proofs",
                     "admin:invx:status:paid:1", "admin:invx:status:overdue:1"):
        assert expected in calls
    _assert_screen_rules(q)
    q_msg = _Query(uid=1001, data="v3:admin:msg")
    await dispatch_v3(q_msg, ctx, 1001, "v3:admin:msg")
    calls = _calls(_markup(q_msg))
    for expected in ("admin:msg:one:1", "admin:msg:all", "v3:admin:reqinbox:open:1",
                     "admin:msg:history"):
        assert expected in calls
    _assert_screen_rules(q_msg)
    # Request inbox lists open requests and replies notify the user.
    db = await get_db()
    await db.insert("user_requests", {
        "request_id": "REQ-INBOX", "user_telegram_id": 5005, "category": "TECHNICAL",
        "subject": "Broken PDF", "description": "Button does nothing.", "status": "PENDING",
        "created_at": now_iso(), "updated_at": now_iso(),
    })
    q_inbox = _Query(uid=1001, data="v3:admin:reqinbox")
    await dispatch_v3(q_inbox, ctx, 1001, "v3:admin:reqinbox:open:1")
    assert "REQ-INBOX" in _text(q_inbox)
    q_req = _Query(uid=1001, data="v3:admin:req")
    await dispatch_v3(q_req, ctx, 1001, "v3:admin:req:REQ-INBOX")
    assert "v3:admin:req:reply:REQ-INBOX:RESOLVED" in _calls(_markup(q_req))
    q_reply = _Query(uid=1001, data="v3:admin:req:reply")
    await dispatch_v3(q_reply, ctx, 1001, "v3:admin:req:reply:REQ-INBOX:RESOLVED")
    assert ctx.user_data["v3_flow"]["kind"] == "adm_req_reply"
    upd = _Update(text="Fixed, please try again.", uid=1001)
    await flows.handle_text(upd, ctx, upd.message.text)
    row = await db.fetchone("SELECT * FROM user_requests WHERE request_id='REQ-INBOX'")
    assert row["status"] == "RESOLVED" and "Fixed" in row["response"]
    user_notif = await db.fetchone(
        "SELECT * FROM notifications WHERE owner_telegram_id=5005 AND event='request_answered'")
    assert user_notif


async def test_admin_account_and_notifications_open_new_screens():
    from bot.menu_v3.router import dispatch_v3
    ctx = _Context(1001)
    q = _Query(uid=1001, data="v3:admin:acct")
    await dispatch_v3(q, ctx, 1001, "v3:admin:acct")
    assert "MY ACCOUNT" in _text(q)
    q_notif = _Query(uid=1001, data="v3:admin:notif")
    await dispatch_v3(q_notif, ctx, 1001, "v3:admin:notif:all:1")
    assert "NOTIFICATIONS" in _text(q_notif)
    assert _markup(q_notif).inline_keyboard[-2][1].callback_data == "v3:admin"


# --- Old buttons open the matching new screen -------------------------------

async def test_old_callbacks_open_matching_new_screens():
    from bot.menu_v3.router import handle_legacy_callback
    from bot.menu_v3.common import encode
    await _user()
    ctx = _Context()
    cases = {
        "user:usermenu": "MAIN MENU",
        "user:account": "MY ACCOUNT",
        "user:help": "HELP & CONTACT",
        "user:history": "ALL REPORTS",
        "user:reports:page:2": "ALL REPORTS",
        "user:reports:search": "SEARCH REPORTS",
        "user:invoices": "ALL INVOICES",
        "import:menu": "IMPORT",
        "import:history:1": "PAST IMPORTS",
        "request:send": "NEW REQUEST",
        "request:mine:1": "ALL REQUESTS",
        "notif:ALL": "NOTIFICATIONS",
        "notif:USER_REQUESTS": "NOTIFICATIONS",
        "user:notifications": "NOTIFICATIONS",
    }
    for old, expected in cases.items():
        q = _Query(data=old)
        handled = await handle_legacy_callback(q, ctx, 5005, old)
        assert handled, old
        assert expected in _text(q), (old, _text(q)[:120])
    # Old invoice button for another user's invoice is still ownership-checked.
    await _invoice(uid=5005, invoice_id="INV-ALIAS", number="INV-9001")
    q_alias = _Query(uid=7007, data="invoice:view:INV-ALIAS")
    assert await handle_legacy_callback(q_alias, _Context(7007), 7007, "invoice:view:INV-ALIAS")
    assert "Invoice Not Found" in _text(q_alias)
    # Old admin:menu opens the new admin menu.
    q_admin = _Query(uid=1001, data="admin:menu")
    assert await handle_legacy_callback(q_admin, _Context(1001), 1001, "admin:menu")
    assert "ADMIN PANEL" in _text(q_admin)


# --- Migration on an old-schema copy ----------------------------------------

async def test_old_schema_copy_migrates_additively_and_keeps_data(tmp_path):
    old_path = tmp_path / "old.db"
    conn = sqlite3.connect(old_path)
    conn.executescript("""
        CREATE TABLE notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_telegram_id INTEGER NOT NULL,
            category TEXT NOT NULL,
            event TEXT NOT NULL,
            subject TEXT,
            detail TEXT,
            created_at TEXT NOT NULL,
            read_at TEXT,
            dedupe_key TEXT
        );
        INSERT INTO notifications (owner_telegram_id, category, event, subject, detail, created_at)
        VALUES (5005, 'SYSTEM', 'scan_completed', 'example.com', 'done', '2026-12-01T00:00:00Z');
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, telegram_id INTEGER UNIQUE NOT NULL,
            username TEXT, display_name TEXT, state TEXT NOT NULL DEFAULT 'PENDING',
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_activity TEXT
        );
        INSERT INTO users (telegram_id, username, display_name, state, created_at, updated_at)
        VALUES (5005, 'alice', 'Alice', 'APPROVED', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
    """)
    conn.commit()
    conn.close()
    # Backup the old copy before the migration.
    from scripts.backup_before_migration import backup_database
    backup_file = backup_database(str(old_path), str(tmp_path / "backups"))
    assert backup_file and (tmp_path / "backups").exists()
    db = Database(str(old_path))
    await db.connect()
    try:
        await db.init_schema()
        cur = await db.conn.execute("PRAGMA table_info(notifications)")
        columns = [row[1] for row in await cur.fetchall()]
        assert "dismissed_at" in columns
        cur = await db.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")
        tables = [row[0] for row in await cur.fetchall()]
        assert "user_settings" in tables
        row = await db.fetchone("SELECT * FROM notifications WHERE owner_telegram_id=5005")
        assert row["subject"] == "example.com" and row["dismissed_at"] is None
        user = await db.fetchone("SELECT * FROM users WHERE telegram_id=5005")
        assert user["username"] == "alice"
        version = await db.fetchone("SELECT name FROM schema_migrations WHERE version=4")
        assert version and version["name"] == "menu_v3_screen_state"
        await db.init_schema()  # idempotent second run
    finally:
        await db.close()
    from pathlib import Path
    assert Path(backup_file).exists()
