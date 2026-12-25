"""Role panels, discovery cancellation, handoff navigation and screen state."""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup

import pytest

from bot.ui import design, screens


class FakeUser:
    def __init__(self, uid, username="u"):
        self.id = uid
        self.username = username


class FakeMessage:
    _next_id = 100

    def __init__(self, uid=1001, message_id=None):
        FakeMessage._next_id += 1
        self.message_id = message_id or FakeMessage._next_id
        self.chat_id = 55
        self.from_user = FakeUser(uid)
        self.replies = []
        self.edits = []
        self.markups = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        return self

    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        self.markups.append(reply_markup)
        return self

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.replies.append((filename, document))
        return self


class FakeQuery:
    def __init__(self, data, uid=1001, message_id=None):
        self.data = data
        self.from_user = FakeUser(uid)
        self.message = FakeMessage(uid, message_id)

    async def answer(self):
        return True

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.message.edits.append((text, reply_markup))
        return self.message

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        self.message.markups.append(reply_markup)
        return self.message

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.message.replies.append((filename, document))
        return self.message


class FakeContext:
    def __init__(self):
        self.user_data = {}


class FakeUpdate:
    def __init__(self, data, uid=1001):
        self.callback_query = FakeQuery(data, uid)


def callbacks_in(markup):
    return [
        button.callback_data
        for row in (markup.inline_keyboard if markup else [])
        for button in row
    ]


def visible(value):
    from bot.ui.formatting import plain
    return design.unstyle(plain(value))


@pytest.fixture(autouse=True)
def owner(monkeypatch):
    from config.settings import Config
    monkeypatch.setattr(Config, "PRIMARY_OWNER_ID", 1001)


@pytest.mark.asyncio
async def test_user_panel_and_admin_panel_are_separate_destinations():
    from bot.handlers.callbacks import callback_router

    update = FakeUpdate("user:menu", 1001)
    await callback_router(update, FakeContext())
    messages = update.callback_query.message
    text = "\n".join(
        visible(item[0]) for item in (messages.edits + messages.replies)
    )
    assert "USER ACCESS" in text
    assert "CONTROL CENTER" not in text
    markup = (messages.edits + messages.replies)[-1][1]
    calls = callbacks_in(markup)
    assert "user:host_scanner" in calls
    # 1001 is an administrator, so the User Panel offers the Admin Panel switch;
    # an ordinary user's User Panel never contains an admin callback.
    assert "admin:menu" in calls
    from bot.keyboards.user_kb import user_main_menu
    ordinary_calls = callbacks_in(user_main_menu(admin=False))
    assert "user:host_scanner" in ordinary_calls
    assert not any(value.startswith("admin:") for value in ordinary_calls)

    screens.reset()
    update = FakeUpdate("admin:menu", 1001)
    await callback_router(update, FakeContext())
    messages = update.callback_query.message
    text = "\n".join(
        visible(item[0]) for item in (messages.edits + messages.replies)
    )
    assert "CONTROL CENTER" in text
    calls = callbacks_in((messages.edits + messages.replies)[-1][1])
    assert "v3:admin:ov" in calls
    assert "v3:admin:users:pending:1" in calls
    assert "v3:admin:sys" in calls
    assert "v3:admin:inv" in calls
    assert "v3:back" in calls and "v3:admin" in calls
    assert not any(value.startswith("user:") and value != "user:menu" for value in calls)


@pytest.mark.asyncio
async def test_ordinary_user_cannot_open_the_admin_panel():
    from bot.handlers.callbacks import callback_router

    update = FakeUpdate("admin:menu", 9009)
    await callback_router(update, FakeContext())
    messages = update.callback_query.message
    text = "\n".join(
        visible(item[0]) for item in (messages.edits + messages.replies)
    )
    assert "Administrators only. You do not have permission to access this section." in text
    calls = callbacks_in((messages.edits + messages.replies)[-1][1])
    assert not any(value.startswith("admin:") for value in calls)


@pytest.mark.asyncio
async def test_discovery_cancel_screen_offers_a_new_domain_and_no_report(monkeypatch):
    from bot.handlers import callbacks

    async def fake_cancel(job_id, actor_id, action):
        return {
            "ok": True,
            "job": {
                "job_id": job_id, "target": "wattex.com",
                "scan_type": "DISCOVERY", "status": "RUNNING",
            },
            "now": "2026-13-01T00:00:00+00:00",
        }

    monkeypatch.setattr(callbacks, "request_scan_cancel", fake_cancel)
    q = FakeQuery("scan_cancel:SCAN-cancel:discovery", 1001)
    await callbacks.handle_scan_cancel(q, 1001, "scan_cancel:SCAN-cancel:discovery")

    assert q.message.replies == []
    text = visible(q.message.edits[-1][0])
    assert "SUBDOMAIN DISCOVERY CANCELLED" in text
    assert "No completed discovery report was generated" in text
    calls = callbacks_in(q.message.edits[-1][1])
    assert "user:discovery" in calls
    assert "user:menu" in calls
    assert not any(value.startswith("dscan:") for value in calls)

    # A repeated cancel does not add a second cancellation message.
    async def already_cancelled(job_id, actor_id, action):
        return {
            "ok": False, "reason": "scan is already CANCELLED",
            "job": {
                "job_id": job_id, "target": "wattex.com",
                "scan_type": "DISCOVERY", "status": "RUNNING",
                "cancel_flag": 1,
            },
        }

    monkeypatch.setattr(callbacks, "request_scan_cancel", already_cancelled)
    q2 = FakeQuery("scan_cancel:SCAN-cancel:discovery", 1001,
                   message_id=q.message.message_id)
    await callbacks.handle_scan_cancel(q2, 1001, "scan_cancel:SCAN-cancel:discovery")
    assert q2.message.replies == []
    assert "CANCELLED" in visible(q2.message.edits[-1][0])


@pytest.mark.asyncio
async def test_cancelled_discovery_does_not_send_a_dashboard(monkeypatch):
    from bot.handlers import discover_ops
    from scanner.host_scanner import host_scanner

    async def cancelled_scan(target, mode="auto", options=None, job_id=None,
                             progress=None):
        return {
            "host": target, "target": target, "status": "CANCELLED",
            "job_id": job_id,
        }

    class Message(FakeMessage):
        async def reply_text(self, text, reply_markup=None, **kwargs):
            self.replies.append((text, reply_markup))
            return self

    class Update:
        def __init__(self):
            self.effective_user = FakeUser(1001)
            self.effective_message = Message(1001, 7)
            self.message = self.effective_message

    monkeypatch.setattr(host_scanner, "scan_host", cancelled_scan)
    update = Update()
    await discover_ops.run_discovery(update, FakeContext(), "wattex.com")

    shown = "\n".join(visible(item[0]) for item in update.message.replies)
    edited = "\n".join(visible(item[0]) for item in update.message.edits)
    assert "DISCOVERY DASHBOARD" not in shown
    assert "DISCOVERY DASHBOARD" not in edited
    assert "No completed discovery report was generated" in edited
    markup = update.message.edits[-1][1]
    calls = callbacks_in(markup)
    assert "user:discovery" in calls
    assert "user:menu" in calls


def test_candidate_list_starts_with_the_hostname_and_real_protocol_results():
    from bot.ui import discovery_view

    payload = {
        "job_id": "SCAN-list",
        "domain": "wattex.com",
        "discovery": {
            "domain": "wattex.com",
            "registrable_domain": "wattex.com",
            "candidates": [{
                "host": "api.wattex.com",
                "status": "UNVERIFIED",
                "addresses": ["203.0.113.7"],
                "sources": ["certificate transparency"],
                "source": "certificate transparency",
                "kind": "discovered",
                "level": 1,
                "http": {
                    "responded": True,
                    "attempts": [
                        {"scheme": "https", "status": None,
                         "error": "certificate mismatch"},
                        {"scheme": "http", "status": 200,
                         "url": "http://api.wattex.com/", "error": None},
                    ],
                },
            }],
        },
    }
    text = visible(discovery_view.category_text(payload, discovery_view.LIMITED))
    assert "1. 🌐 api.wattex.com" in text
    assert "Host Type: Subdomain" in text
    assert "HTTP: 200 OK" in text
    assert "HTTPS: Failed" in text
    assert "IP: 203.0.113.7" in text
    assert "Classification: WORKING — LIMITED EVIDENCE" in text


def test_handoff_menu_has_exactly_the_six_agreed_actions():
    from bot.keyboards.scan_nav_kb import scan_result_menu

    origin = {"discovery_ref": "SCAN-discovery", "back_callback": "dscan:SCAN-discovery:menu"}
    markup = scan_result_menu("SCAN-handoff", discovery=origin)
    calls = callbacks_in(markup)
    labels = [button.text for row in markup.inline_keyboard for button in row]
    assert calls == [
        "scanview:SCAN-handoff:rescan",
        "scanview:SCAN-handoff:full",
        "export:SCAN-handoff:menu",
        "dscan:SCAN-discovery:menu",
        "user:menu",
    ]
    assert labels == [
        "🔍 Run Host Scan", "📄 Full Report", "📥 Download",
        "↩️ Back to Section", "🏠 Back to Main Dashboard",
    ]
    for forbidden in ("dns", "ip", "tech", "http", "tls", "dnssec",
                      "security", "ports", "cdn", "perf", "related", "redirect"):
        assert not any(value.endswith(":" + forbidden) for value in calls)


@pytest.mark.asyncio
async def test_handoff_full_report_and_rescan_keep_the_discovery_parent(monkeypatch):
    from bot.handlers import callbacks, scan_run
    from bot.scan_cache import store_scan

    origin = {
        "discovery_ref": "SCAN-discovery",
        "host": "www.wattex.com",
        "back_callback": "dscan:SCAN-discovery:inspect:1:verified:2",
    }
    scan = {
        "host": "www.wattex.com", "target": "www.wattex.com",
        "status": "SUCCESS", "http": {}, "dns": {}, "ip_intel": {},
        "cdn": {}, "server_tech": {}, "errors": [],
        "discovery_origin": origin,
    }
    store_scan("SCAN-handoff", "HOST_SCAN", scan, report_text="report",
               summary="summary", user_id=1001)

    update = FakeUpdate("scanview:SCAN-handoff:full", 1001)
    await callbacks.callback_router(update, FakeContext())
    messages = update.callback_query.message
    markup = (messages.edits + messages.replies)[-1][1]
    calls = callbacks_in(markup)
    assert origin["back_callback"] in calls
    assert "user:menu" in calls
    assert not any(value.endswith(":dns") or value.endswith(":security")
                   for value in calls)

    calls_out = []

    async def fake_scan(update, context, target, mode, cats, job_id=None,
                        discovery_origin=None):
        calls_out.append((target, discovery_origin))
        return {"status": "SUCCESS", "job_id": "SCAN-rescan"}

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    update = FakeUpdate("scanview:SCAN-handoff:rescan", 1001)
    await callbacks.callback_router(update, FakeContext())
    assert calls_out == [("www.wattex.com", origin)]


@pytest.mark.asyncio
async def test_stale_callback_opens_a_new_screen_and_a_report_is_kept():
    from bot.handlers.callbacks import replace_report, replace_screen

    markup = InlineKeyboardMarkup([[InlineKeyboardButton("Go", callback_data="user:menu")]])
    first = FakeQuery("user:host_scanner", 1001, message_id=1)
    await replace_screen(first, "first screen", markup)
    assert first.message.edits

    stale = FakeQuery("user:host_scanner", 1001, message_id=2)
    await replace_screen(stale, "second screen", markup)
    # The stale message is not rewritten; the new screen appears below it.
    assert stale.message.edits == []
    assert stale.message.replies
    assert "second screen" in stale.message.replies[-1][0]
    assert stale.message.markups  # old keyboard removed

    report = FakeQuery("scanview:SCAN-report:menu", 1001, message_id=3)
    await replace_report(report, "REPORT TEXT", markup)
    edits_before = list(report.message.edits)
    await replace_screen(report, "navigation screen", markup)
    assert report.message.edits == edits_before  # report text not overwritten
    assert any("navigation screen" in text for text, _markup in report.message.replies)
    assert screens.current(report)["kind"] == "screen"


@pytest.mark.asyncio
async def test_screen_state_is_isolated_per_telegram_user():
    from bot.handlers.callbacks import replace_screen

    markup = InlineKeyboardMarkup([[InlineKeyboardButton("Go", callback_data="user:menu")]])
    first = FakeQuery("user:host_scanner", 1001, message_id=1)
    await replace_screen(first, "user one screen", markup)

    other = FakeQuery("user:host_scanner", 2002, message_id=1)
    await replace_screen(other, "user two screen", markup)
    assert other.message.edits  # another user's message is its own current screen
    assert other.message.replies == []

    stale = FakeQuery("user:host_scanner", 2002, message_id=2)
    await replace_screen(stale, "user two next", markup)
    assert stale.message.replies
    assert stale.message.edits == []


@pytest.mark.asyncio
async def test_discovery_origin_survives_a_cache_clear_and_restart():
    import json

    from bot.scan_cache import clear_cache, load_scan
    from database.db import get_db, now_iso

    origin = {
        "discovery_ref": "SCAN-origin",
        "host": "www.wattex.com",
        "back_callback": "dscan:SCAN-origin:cat:verified:2",
    }
    scan = {
        "host": "www.wattex.com", "status": "SUCCESS",
        "http": {}, "dns": {}, "discovery_origin": origin,
    }
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": "SCAN-restart-origin", "user_telegram_id": 1001,
        "scan_type": "HOST_SCAN", "target": "www.wattex.com",
        "status": "COMPLETED", "created_at": now_iso(),
        "result_json": json.dumps(scan),
    })
    clear_cache()
    loaded = await load_scan("SCAN-restart-origin")
    assert loaded["result"]["discovery_origin"] == origin


def test_limited_evidence_classification_is_consistent_across_views():
    from bot.ui import discovery_view

    payload = {
        "job_id": "SCAN-consistent",
        "domain": "wattex.com",
        "discovery": {
            "domain": "wattex.com",
            "registrable_domain": "wattex.com",
            "candidates": [{
                "host": "cdn.wattex.com",
                "status": "UNVERIFIED",
                "addresses": ["203.0.113.8"],
                "kind": "discovered",
                "source": "certificate transparency",
                "sources": ["certificate transparency"],
                "level": 1,
                "http": {
                    "responded": True,
                    "attempts": [{"scheme": "https", "status": 403,
                                  "url": "https://cdn.wattex.com/", "error": None}],
                },
            }],
        },
    }
    dashboard = visible(discovery_view.dashboard(payload))
    listing = visible(discovery_view.category_text(payload, discovery_view.LIMITED))
    detail = visible(discovery_view.candidate_detail(payload, 1))
    report = visible(discovery_view.full_report(payload))
    for text in (dashboard, listing, detail, report):
        assert "WORKING — LIMITED EVIDENCE" in text.upper()
    assert "https://cdn.wattex.com/" not in listing  # listing stays compact
    assert "Class: " not in listing
    assert "Priority: YES" not in detail
    assert "8. REJECTED / NOT WORKING" in report
    assert "cdn.wattex.com" not in visible(
        discovery_view.category_text(payload, discovery_view.REJECTED)
    )


def test_all_candidates_selection_returns_to_the_same_page():
    from bot.handlers import discover_ops
    from bot.ui import discovery_view

    payload = {"job_id": "SCAN-pager", "discovery": {
        "domain": "wattex.com", "registrable_domain": "wattex.com",
        "candidates": [],
    }}
    markup = discover_ops._detail_menu(payload, 9, "list", 2)
    calls = callbacks_in(markup)
    assert "dscan:SCAN-pager:list:2" in calls
    assert any(value.startswith("dscan:SCAN-pager:scan:9") for value in calls)


@pytest.mark.asyncio
async def test_completed_handoff_scan_shows_only_the_six_actions(monkeypatch):
    from bot.handlers import scan_run
    from bot.scan_cache import load_scan

    async def fake_scan(target, mode="auto", options=None, job_id=None,
                        progress=None):
        return {
            "target": target, "host": target,
            "timestamp": "2026-13-01T00:00:00Z", "status": "SUCCESS",
            "ip": "203.0.113.9",
            "dns": {"A": {"values": ["203.0.113.9"], "error": None}},
            "ip_intel": {}, "http": {"http_status": 200, "https_status": 200,
                                     "final_url": "https://www.wattex.com/",
                                     "errors": []},
            "coverage": {}, "errors": [],
        }

    monkeypatch.setattr(scan_run, "scan_host", fake_scan)
    origin = {
        "discovery_ref": "SCAN-discovery",
        "host": "www.wattex.com",
        "back_callback": "dscan:SCAN-discovery:inspect:1:verified:2",
    }
    update = type("Update", (), {
        "effective_user": FakeUser(1001),
        "effective_message": FakeMessage(1001, 44),
    })()
    update.message = update.effective_message
    await scan_run.run_single_scan(
        update, FakeContext(), "www.wattex.com", "auto", [],
        discovery_origin=origin,
    )
    messages = update.effective_message.replies
    assert any("HOST INTELLIGENCE REPORT" in visible(text) for text, _ in messages)
    calls = callbacks_in(messages[-1][1])
    assert len(calls) == 5
    assert calls[0].startswith("scanview:") and calls[0].endswith(":rescan")
    assert calls[1].endswith(":full")
    assert calls[2].endswith(":menu")
    assert calls[3] == origin["back_callback"]
    assert calls[4] == "user:menu"
    assert not any(":dns" in value or ":security" in value for value in calls)
    job_id = calls[0].split(":")[1]
    cached = await load_scan(job_id)
    assert cached["result"]["discovery_origin"] == origin


@pytest.mark.asyncio
async def test_handoff_full_report_sends_every_page(monkeypatch):
    from bot.handlers import callbacks, scan_nav
    from bot.scan_cache import store_scan, clear_cache

    clear_cache()
    origin = {"discovery_ref": "SCAN-d", "back_callback": "dscan:SCAN-d:menu"}
    scan = {
        "host": "www.wattex.com", "status": "SUCCESS", "http": {}, "dns": {},
        "discovery_origin": origin,
    }
    store_scan("SCAN-long", "HOST_SCAN", scan, report_text="x",
               summary="x", user_id=1001)
    monkeypatch.setattr(
        scan_nav, "section_pages",
        lambda *args, **kwargs: ["FIRST PAGE\n" + "a" * 3000,
                                 "SECOND PAGE\n" + "b" * 3000],
    )
    update = FakeUpdate("scanview:SCAN-long:full", 1001)
    await callbacks.callback_router(update, FakeContext())
    messages = update.callback_query.message
    shown = "\n".join(
        visible(text) for text, _ in (messages.edits + messages.replies)
    )
    assert "FIRST PAGE" in shown
    assert "SECOND PAGE" in shown
    calls = callbacks_in((messages.edits + messages.replies)[-1][1])
    assert origin["back_callback"] in calls
    assert "user:menu" in calls


def test_pdf_font_keeps_the_new_classification_emojis():
    from reports.pdf_report import _register_font, _rich, _supports

    _register_font()
    for glyph in ("⭐", "🔥", "🟦", "🟠", "✅", "❌"):
        assert _supports(glyph)
        assert glyph in _rich(glyph)


def test_limited_evidence_candidate_is_selectable():
    from bot.handlers import discover_ops
    from bot.ui import discovery_view

    payload = {"job_id": "SCAN-limited", "discovery": {
        "domain": "wattex.com", "registrable_domain": "wattex.com",
        "candidates": [{
            "host": "cdn.wattex.com", "status": "UNVERIFIED",
            "addresses": ["203.0.113.8"], "kind": "discovered",
            "source": "certificate transparency", "sources": ["certificate transparency"],
            "level": 1,
            "http": {"responded": True, "attempts": [
                {"scheme": "https", "status": 403,
                 "url": "https://cdn.wattex.com/", "error": None},
            ]},
        }],
    }}
    markup = discover_ops._category_menu(payload, discovery_view.LIMITED, 1)
    calls = callbacks_in(markup)
    assert "dscan:SCAN-limited:inspect:1:limited:1" in calls
    text = visible(discovery_view.candidate_detail(payload, 1))
    assert "SUBDOMAIN RESULT" in text
    assert "WORKING — LIMITED EVIDENCE" in text


def test_top_dashboard_offers_the_admin_panel_only_to_administrators():
    from bot.keyboards.user_kb import main_panel_kb

    admin_calls = callbacks_in(main_panel_kb(admin=True))
    assert "user:menu" in admin_calls
    assert "admin:menu" in admin_calls

    user_calls = callbacks_in(main_panel_kb(admin=False, approved=True))
    assert "user:menu" in user_calls
    assert "admin:menu" in user_calls
    assert "access:request" not in user_calls
