"""Daily 9:00 AM report: emoji structure, notification workflow and controls."""
import html
import re
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from telegram import InlineKeyboardMarkup

from bot.ui import design, screens
from database.db import get_db, now_iso


class _Sent:
    def __init__(self, message_id):
        self.message_id = message_id


class _Bot:
    def __init__(self, fail_times=0):
        self.fail_times = fail_times
        self.messages = []
        self.documents = []
        self.edits = []

    async def send_message(self, chat_id, text, **kwargs):
        if self.fail_times > 0:
            self.fail_times -= 1
            raise RuntimeError("Telegram unavailable")
        self.messages.append({"chat_id": chat_id, "text": text, **kwargs})
        return _Sent(7000 + len(self.messages))

    async def send_document(self, chat_id, document=None, filename=None, **kwargs):
        if self.fail_times > 0:
            self.fail_times -= 1
            raise RuntimeError("Telegram unavailable")
        self.documents.append({
            "chat_id": chat_id, "document": document,
            "filename": filename, **kwargs,
        })
        return _Sent(8000 + len(self.documents))


class _Message:
    _next = 2000

    def __init__(self, message_id=None, chat_id=1001):
        _Message._next += 1
        self.message_id = message_id or _Message._next
        self.chat_id = chat_id
        self.replies = []
        self.edits = []
        self.markup_edits = []
        self.documents = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        return _Message(chat_id=self.chat_id)

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        self.markup_edits.append(reply_markup)
        return True

    async def reply_document(self, document=None, filename=None,
                             reply_markup=None, **kwargs):
        self.documents.append({
            "document": document, "filename": filename,
            "reply_markup": reply_markup, **kwargs,
        })
        return _Message(chat_id=self.chat_id)


class _Query:
    def __init__(self, data, uid=1001, message=None):
        self.data = data
        self.from_user = SimpleNamespace(id=uid, username="owner")
        self.message = message or _Message(chat_id=uid)
        self.answers = 0

    async def answer(self, *args, **kwargs):
        self.answers += 1
        return True

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        return await self.message.edit_message_text(
            text, reply_markup=reply_markup, **kwargs,
        )

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        return await self.message.edit_message_reply_markup(
            reply_markup=reply_markup, **kwargs,
        )


class _Update:
    def __init__(self, data, uid=1001, message=None):
        self.callback_query = _Query(data, uid, message)
        self.effective_user = self.callback_query.from_user


class _Context:
    def __init__(self):
        self.user_data = {}
        self.bot = None


def _rows(markup):
    if isinstance(markup, InlineKeyboardMarkup):
        return list(markup.inline_keyboard)
    if hasattr(markup, "inline_keyboard"):
        return list(markup.inline_keyboard)
    return []


def _buttons(markup):
    return [button for row in _rows(markup) for button in row]


def _plain(value):
    return design.unstyle(html.unescape(re.sub(r"<[^>]+>", "", str(value or ""))))


def _has_leading_emoji(line):
    value = str(line or "").strip()
    return bool(value) and not (value[0].isalnum() or value[0] in "([{</")


def _stats(**overrides):
    base = {
        "report_date": "2026-12-17",
        "period_label": "2026-12-16 09:00 to 2026-12-17 09:00 (UTC)",
        "generated_at": "2026-12-17T09:00:00+00:00",
        "total_users": 12, "approved_users": 9, "pending_users": 1,
        "registry_hosts": 25, "verified_hosts": 15,
        "unverified_hosts": 4, "rejected_hosts": 6,
        "scans": 20, "successful_scans": 12, "incomplete_scans": 3,
        "failed_scans": 2, "cancelled_scans": 1, "image_scans": 4,
        "reports_ready": 9, "report_failures": 1, "discoveries": 8,
        "outages": 2, "recoveries": 1, "registry_changes": 5,
    }
    base.update(overrides)
    return base


def test_daily_report_has_emoji_for_every_section_field_and_button():
    from reports.daily_report import build_daily_report, report_markup

    text = build_daily_report(_stats(), report_id="DAILY-20261217-1001")
    for heading in (
        "📊 𝗗𝗔𝗜𝗟𝗬 𝗥𝗘𝗣𝗢𝗥𝗧",
        "🔔 𝗗𝗔𝗜𝗟𝗬 𝗥𝗘𝗣𝗢𝗥𝗧 𝗡𝗢𝗧𝗜𝗙𝗜𝗖𝗔𝗧𝗜𝗢𝗡",
        "📊 𝗥𝗘𝗣𝗢𝗥𝗧 𝗢𝗩𝗘𝗥𝗩𝗜𝗘𝗪",
        "📅 𝗥𝗘𝗣𝗢𝗥𝗧𝗜𝗡𝗚 𝗗𝗔𝗧𝗘 𝗔𝗡𝗗 𝗣𝗘𝗥𝗜𝗢𝗗",
        "🌐 𝗛𝗢𝗦𝗧 𝗔𝗡𝗗 𝗦𝗖𝗔𝗡𝗡𝗜𝗡𝗚 𝗦𝗧𝗔𝗧𝗜𝗦𝗧𝗜𝗖𝗦",
        "✅ 𝗦𝗨𝗖𝗖𝗘𝗦𝗦𝗙𝗨𝗟 𝗢𝗥 𝗩𝗘𝗥𝗜𝗙𝗜𝗘𝗗 𝗥𝗘𝗦𝗨𝗟𝗧𝗦",
        "⚠️ 𝗪𝗔𝗥𝗡𝗜𝗡𝗚𝗦 𝗔𝗡𝗗 𝗜𝗡𝗖𝗢𝗠𝗣𝗟𝗘𝗧𝗘 𝗥𝗘𝗦𝗨𝗟𝗧𝗦",
        "❌ 𝗙𝗔𝗜𝗟𝗘𝗗 𝗢𝗥 𝗥𝗘𝗝𝗘𝗖𝗧𝗘𝗗 𝗥𝗘𝗦𝗨𝗟𝗧𝗦",
        "📈 𝗥𝗘𝗟𝗘𝗩𝗔𝗡𝗧 𝗦𝗨𝗠𝗠𝗔𝗥𝗜𝗘𝗦 𝗔𝗡𝗗 𝗦𝗧𝗔𝗧𝗜𝗦𝗧𝗜𝗖𝗦",
    ):
        assert heading in text, heading
    for value in (
        "2026-12-17", "2026-12-16 09:00 to 2026-12-17 09:00 (UTC)",
        "TOTAL USERS: 12", "REGISTRY HOSTS: 25", "SCANS (24H): 20",
        "SUCCESSFUL SCANS (24H): 12", "VERIFIED HOSTS: 15",
        "INCOMPLETE SCANS (24H): 3", "OUTAGES (24H): 2",
        "FAILED SCANS (24H): 2", "REJECTED HOSTS: 6",
        "COMPLETION SUMMARY: 12 successful · 3 incomplete · 2 failed · 1 cancelled",
    ):
        assert value in text, value
    from bot.ui.formatting import render
    visible = _plain(render(text))
    for line in visible.splitlines():
        if line.strip():
            assert _has_leading_emoji(line), line

    markup = report_markup("DAILY-20261217-1001")
    rows = _rows(markup)
    assert all(1 <= len(row) <= 2 for row in rows)
    labels = [button.text for button in _buttons(markup)]
    callbacks = [button.callback_data for button in _buttons(markup)]
    assert all(_has_leading_emoji(label) for label in labels)
    assert "📊 View Full Summary" in labels
    assert "📥 Download Report" in labels
    assert "🔔 Open Notifications" in labels
    assert "🏠 Return to Dashboard" in labels
    assert "daily:view:DAILY-20261217-1001" in callbacks
    assert "daily:download:DAILY-20261217-1001" in callbacks
    assert "notif:MENU" in callbacks and "user:menu" in callbacks


@pytest.mark.asyncio
async def test_daily_stats_keep_real_existing_counts_and_categories():
    from reports.daily_report import collect_daily_stats

    db = await get_db()
    now = datetime.now(timezone.utc)
    stamp = now.isoformat()
    await db.insert("users", {
        "telegram_id": 5001, "username": "approved", "state": "APPROVED",
        "created_at": stamp, "updated_at": stamp,
    })
    await db.insert("users", {
        "telegram_id": 5002, "username": "pending", "state": "PENDING",
        "created_at": stamp, "updated_at": stamp,
    })
    for index, status in enumerate((
        "COMPLETED", "SUCCESS", "PARTIAL", "INTERRUPTED", "FAILED",
        "ERROR", "CANCELLED",
    ), start=1):
        await db.insert("scan_jobs", {
            "job_id": "SCAN-daily-%d" % index, "user_telegram_id": 5001,
            "scan_type": "HOST_SCAN", "target": "h%d.example" % index,
            "status": status, "created_at": stamp,
        })
    for index, verification in enumerate(("VERIFIED", "UNVERIFIED", "REJECTED"), start=1):
        await db.insert("registry_entries", {
            "registry_number": 900 + index, "host": "r%d.example" % index,
            "first_discovered": stamp, "verification_status": verification,
            "status": "REJECTED" if verification == "REJECTED" else "ACTIVE",
        })
    for alert_type in ("OUTAGE", "OUTAGE", "RECOVERY"):
        await db.insert("alerts", {
            "alert_type": alert_type, "title": "Alert", "message": "Test",
            "created_at": stamp,
        })
    await db.insert("registry_history", {
        "registry_number": 901, "change_type": "updated", "changed_at": stamp,
    })

    stats = await collect_daily_stats(now)
    assert stats["report_date"] == now.astimezone().strftime("%Y-%m-%d")
    assert stats["total_users"] == 2 and stats["approved_users"] == 1
    assert stats["pending_users"] == 1
    assert stats["registry_hosts"] == 3
    assert stats["verified_hosts"] == 1
    assert stats["unverified_hosts"] == 1
    assert stats["rejected_hosts"] == 1
    assert stats["scans"] == 7
    assert stats["successful_scans"] == 2
    assert stats["incomplete_scans"] == 2
    assert stats["failed_scans"] == 2
    assert stats["cancelled_scans"] == 1
    assert stats["outages"] == 2 and stats["recoveries"] == 1
    assert stats["registry_changes"] == 1


@pytest.mark.asyncio
async def test_9am_summary_uses_notification_outbox_and_attaches_buttons():
    from notifications.notification_queue import process_outbox
    from reports.daily_report import report_markup
    from workers.scheduler import Scheduler

    db = await get_db()
    bot = _Bot()
    scheduler = Scheduler(bot=bot)
    report_id = await scheduler.generate_daily_summary()
    assert report_id and report_id.startswith("DAILY-")

    # The scheduler queued one notification; it did not send directly or edit
    # any dashboard message.
    assert bot.messages == [] and bot.edits == []
    outbox = await db.fetchall("SELECT * FROM notification_outbox")
    assert len(outbox) == 1
    row = outbox[0]
    assert row["event_type"] == "DAILY_REPORT"
    assert row["owner_telegram_id"] == 1001
    assert row["status"] == "PENDING"
    assert "reply_markup" in row["payload"]

    await process_outbox(bot)
    assert len(bot.messages) == 1
    sent = bot.messages[0]
    assert sent["chat_id"] == 1001
    assert sent["parse_mode"] == "HTML"
    assert isinstance(sent["reply_markup"], InlineKeyboardMarkup)
    assert [b.callback_data for b in _buttons(sent["reply_markup"])] == [
        b.callback_data for b in _buttons(report_markup(report_id))
    ]
    visible = design.unstyle(sent["text"])
    assert "DAILY REPORT NOTIFICATION" in visible
    assert "REPORTING DATE AND PERIOD" in visible
    assert "HOST AND SCANNING STATISTICS" in visible
    assert "FAILED OR REJECTED RESULTS" in visible
    assert "PENDING ACCESS REQUESTS" in visible

    delivered = await db.fetchone(
        "SELECT * FROM notification_outbox WHERE notification_id=?",
        (row["notification_id"],),
    )
    assert delivered["status"] == "DELIVERED"
    assert delivered["telegram_message_id"] == 7001
    report = await db.fetchone(
        "SELECT * FROM daily_reports WHERE report_id=?", (report_id,),
    )
    assert report and report["owner_telegram_id"] == 1001
    from notifications import centre
    centre_rows = await centre.list_for(1001, centre.SYSTEM)
    assert any(item["event"] == "daily_report" for item in centre_rows)

    # A repeated trigger on the same date does not create a second report row
    # or a second notification.
    await scheduler.generate_daily_summary()
    assert int((await db.fetchone(
        "SELECT COUNT(*) c FROM daily_reports",
    ))["c"]) == 1
    assert int((await db.fetchone(
        "SELECT COUNT(*) c FROM notification_outbox",
    ))["c"]) == 1
    await process_outbox(bot)
    assert len(bot.messages) == 1


@pytest.mark.asyncio
async def test_daily_notification_failure_retries_without_duplicate_report():
    from notifications.notification_queue import process_outbox
    from workers.scheduler import Scheduler

    db = await get_db()
    failing = _Bot(fail_times=1)
    scheduler = Scheduler(bot=failing)
    report_id = await scheduler.generate_daily_summary()
    await process_outbox(failing)
    row = await db.fetchone("SELECT * FROM notification_outbox")
    assert row["status"] == "RETRYING"
    assert int(row["attempts"]) == 1
    assert row["telegram_message_id"] is None

    # The scheduler repeat reuses the same pending retry row.
    await scheduler.generate_daily_summary()
    assert int((await db.fetchone(
        "SELECT COUNT(*) c FROM notification_outbox",
    ))["c"]) == 1
    await db.update(
        "notification_outbox",
        {"next_attempt_at": (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()},
        "notification_id=?", (row["notification_id"],),
    )
    bot = _Bot()
    await process_outbox(bot)
    assert len(bot.messages) == 1
    final = await db.fetchone("SELECT * FROM notification_outbox")
    assert final["status"] == "DELIVERED"
    report = await db.fetchone(
        "SELECT * FROM daily_reports WHERE report_id=?", (report_id,),
    )
    assert report is not None


@pytest.mark.asyncio
async def test_daily_report_actions_do_not_edit_old_dashboard_and_document_owns_controls():
    from bot.handlers.callbacks import callback_router
    from reports.daily_report import deliver_daily_report, report_markup

    delivered = await deliver_daily_report(1001)
    report_id = delivered["report_id"]

    # An older dashboard message currently owns navigation.
    old_dashboard = SimpleNamespace(
        from_user=SimpleNamespace(id=1001),
        message=SimpleNamespace(chat_id=1001, message_id=1000),
    )
    screens.remember(old_dashboard, kind="screen")
    daily_message = _Message(message_id=5000)
    update = _Update("daily:view:%s" % report_id, message=daily_message)
    await callback_router(update, _Context())

    # No callback edited the old dashboard or inserted controls before the
    # daily report.  The old report keyboard is cleared and the response is
    # sent after the report with its controls attached.
    assert daily_message.edits == []
    assert daily_message.markup_edits == [None]
    assert daily_message.replies
    response_text, response_markup = daily_message.replies[-1]
    assert "DAILY REPORT NOTIFICATION" in design.unstyle(response_text)
    assert [b.callback_data for b in _buttons(response_markup)] == [
        b.callback_data for b in _buttons(report_markup(report_id))
    ]

    # Download puts the controls on the document itself, with no menu before.
    download_message = _Message(message_id=6000)
    download = _Update("daily:download:%s" % report_id, message=download_message)
    await callback_router(download, _Context())
    assert download_message.replies == []
    assert len(download_message.documents) == 1
    doc = download_message.documents[0]
    assert doc["filename"].startswith("daily-report-")
    assert doc["filename"].endswith(".pdf")
    assert doc["document"].startswith(b"%PDF")
    assert _plain(doc["caption"]).find("DAILY REPORT DOWNLOAD") >= 0
    assert all(1 <= len(row) <= 2 for row in _rows(doc["reply_markup"]))
    doc_labels = [b.text for b in _buttons(doc["reply_markup"])]
    assert all(_has_leading_emoji(label) for label in doc_labels)
    assert "daily:view:%s" % report_id in [
        b.callback_data for b in _buttons(doc["reply_markup"])
    ]
    assert download_message.markup_edits == [None]

    # The notifications centre also opens after the report, never by editing an
    # old dashboard message or adding a stray menu before the report.
    notif_message = _Message(message_id=6002)
    from security.auth import create_user, set_user_state
    try:
        await create_user(1001, username="daily_owner")
    except Exception:
        pass
    await set_user_state(1001, "APPROVED", actor_id=1001, reason="test")
    from bot.menu_v3.router import dispatch_v3
    notif_query = _Query("v3:notif:all:1", uid=1001, message=notif_message)
    await dispatch_v3(notif_query, _Context(), 1001, "v3:notif:all:1")
    notif_outputs = []
    if notif_message.edits:
        notif_outputs.append(notif_message.edits[-1])
    if notif_message.replies:
        notif_outputs.append(notif_message.replies[-1])
    assert notif_outputs
    assert "NOTIFICATIONS" in design.unstyle(notif_outputs[-1][0]).upper()
    notif_calls = [b.callback_data for b in _buttons(notif_outputs[-1][1])]
    assert not any(call.startswith("daily:") for call in notif_calls)

    # The dashboard remains reachable and does not inherit daily controls.
    dashboard_message = _Message(message_id=6001)
    dashboard = _Update("user:menu", message=dashboard_message)
    await callback_router(dashboard, _Context())
    dashboard_outputs = dashboard_message.replies + dashboard_message.edits
    assert dashboard_outputs
    dashboard_markup = dashboard_outputs[-1][1]
    dashboard_calls = [b.callback_data for b in _buttons(dashboard_markup)]
    assert "user:host_scanner" in dashboard_calls
    assert not any(call.startswith("daily:") for call in dashboard_calls)
    assert all(1 <= len(row) <= 2 for row in _rows(dashboard_markup))


@pytest.mark.asyncio
async def test_next_day_report_gets_a_new_message_and_its_own_controls():
    from notifications.notification_queue import process_outbox
    from reports.daily_report import deliver_daily_report

    db = await get_db()
    bot = _Bot()
    day_one = await deliver_daily_report(
        1001, now=datetime(2026, 12, 17, 9, 0, tzinfo=timezone.utc),
    )
    await process_outbox(bot)
    day_two = await deliver_daily_report(
        1001, now=datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc),
    )
    await process_outbox(bot)

    assert day_one["report_id"] != day_two["report_id"]
    assert len(bot.messages) == 2
    assert bot.messages[0]["chat_id"] == bot.messages[1]["chat_id"] == 1001
    first_calls = [b.callback_data for b in _buttons(bot.messages[0]["reply_markup"])]
    second_calls = [b.callback_data for b in _buttons(bot.messages[1]["reply_markup"])]
    assert all(day_one["report_id"] in call for call in first_calls if call.startswith("daily:"))
    assert all(day_two["report_id"] in call for call in second_calls if call.startswith("daily:"))
    assert day_two["report_id"] not in " ".join(first_calls)
    assert int((await db.fetchone(
        "SELECT COUNT(*) c FROM daily_reports",
    ))["c"]) == 2
    assert int((await db.fetchone(
        "SELECT COUNT(*) c FROM notification_outbox WHERE status='DELIVERED'",
    ))["c"]) == 2
    assert bot.edits == []


@pytest.mark.asyncio
async def test_scheduled_daily_report_attaches_controls_to_document():
    from reports.scheduled_execution import process_due_scheduled_reports
    from security.auth import create_user, set_user_state

    await create_user(8201, username="sched_user", display_name="Sched User")
    await set_user_state(8201, "APPROVED", actor_id=1001, reason="test")
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": "SCAN-daily-sched", "user_telegram_id": 8201,
        "scan_type": "HOST_SCAN", "target": "daily.example",
        "status": "COMPLETED", "created_at": now_iso(), "finished_at": now_iso(),
    })
    from bot.scan_cache import store_scan
    store_scan(
        "SCAN-daily-sched", "HOST_SCAN",
        {"host": "daily.example", "target": "daily.example",
         "status": "SUCCESS", "timestamp": now_iso(), "dns": {}, "http": {},
         "ip": None, "errors": []},
        report_text="report", summary="summary", user_id=8201,
    )
    now = datetime.now(timezone.utc)
    await db.insert("scheduled_reports", {
        "schedule_id": "SCH-DAILY-9", "name": "Daily 9 AM Report",
        "scope": "scan:SCAN-daily-sched", "recipients": "8201",
        "frequency": "DAILY", "next_run_at": (now - timedelta(minutes=1)).isoformat(),
        "enabled": 1, "created_by": 1001, "created_at": now_iso(),
        "updated_at": now_iso(), "report_type": "HOST_SCAN", "format": "txt",
        "template_id": "default", "timezone": "UTC", "time_of_day": "09:00",
        "day_of_week": 1, "day_of_month": 1,
        "config_json": '{"sections":["overview"],"layout":"detailed"}',
        "max_attempts": 3,
    })
    bot = _Bot()
    results = await process_due_scheduled_reports(bot=bot, now=now)
    assert any(r["status"] == "COMPLETED" for r in results if r.get("schedule_id") == "SCH-DAILY-9")
    assert len(bot.documents) == 1
    doc = bot.documents[0]
    caption = _plain(doc["caption"]).upper()
    assert "DAILY REPORT NOTIFICATION" in caption
    assert "DAILY 9 AM REPORT" in caption
    assert "ATTACHED TO THIS DOCUMENT" in caption
    markup = doc["reply_markup"]
    assert isinstance(markup, InlineKeyboardMarkup)
    rows = _rows(markup)
    assert all(1 <= len(row) <= 2 for row in rows)
    labels = [b.text for b in _buttons(markup)]
    assert all(_has_leading_emoji(label) for label in labels)
    calls = [b.callback_data for b in _buttons(markup)]
    assert "user:reports" in calls and "user:menu" in calls
    assert "notif:MENU" in calls
    # Controls belong to the document, never to a separate menu sent first.
    assert bot.messages == []

    # Repeating the tick sends neither another report nor another keyboard.
    again = await process_due_scheduled_reports(bot=bot, now=now)
    assert again == []
    assert len(bot.documents) == 1


class _CommandMessage:
    def __init__(self, chat_id):
        self.chat = SimpleNamespace(id=chat_id)
        self.chat_id = chat_id
        self.replies = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        return _Message(chat_id=self.chat_id)


class _CommandUpdate:
    def __init__(self, uid=1001, chat_id=None):
        chat_id = uid if chat_id is None else chat_id
        self.effective_user = SimpleNamespace(id=uid, username="owner")
        self.effective_chat = SimpleNamespace(
            id=chat_id, type="private" if chat_id == uid else "group",
        )
        self.message = _CommandMessage(chat_id)


@pytest.mark.asyncio
async def test_owner_previewdaily_sends_current_report_and_buttons_without_side_effects():
    from bot.handlers.daily_ops import previewdaily_command
    from config.settings import Config
    from reports.daily_report import deliver_daily_report

    db = await get_db()
    schedule_before = Config.DAILY_SUMMARY_TIME
    update = _CommandUpdate(uid=1001)
    await previewdaily_command(update, _Context())

    assert len(update.message.replies) == 1
    text, markup = update.message.replies[0]
    visible = _plain(text)
    assert "⚡ DEIZZEN HOSTINTEL" in visible
    assert "📊 𝗗𝗔𝗜𝗟𝗬 𝗥𝗘𝗣𝗢𝗥𝗧" in text
    assert "OWNER-ONLY PREVIEW" in visible.upper()
    assert "DAILY-PREVIEW-" in visible
    for line in visible.splitlines():
        if line.strip():
            assert _has_leading_emoji(line), line

    labels = [button.text for button in _buttons(markup)]
    assert labels == [
        "📊 View Full Summary", "📥 Download Report",
        "🔔 Open Notifications", "🏠 Return to Dashboard",
    ]
    callbacks = [button.callback_data for button in _buttons(markup)]
    assert callbacks[0].startswith("daily:view:DAILY-PREVIEW-")
    assert callbacks[1].startswith("daily:download:DAILY-PREVIEW-")
    assert callbacks[2:] == ["notif:MENU", "user:menu"]

    for table in ("daily_reports", "notification_outbox", "notifications"):
        row = await db.fetchone("SELECT COUNT(*) c FROM %s" % table)
        assert int(row["c"]) == 0, table
    assert Config.DAILY_SUMMARY_TIME == schedule_before

    # The next 9:00 AM delivery still creates its own real report and outbox row.
    delivered = await deliver_daily_report(1001)
    assert delivered["report_id"].startswith("DAILY-")
    assert "PREVIEW" not in delivered["report_id"]
    rows = await db.fetchall("SELECT report_id FROM daily_reports")
    assert [row["report_id"] for row in rows] == [delivered["report_id"]]
    outbox = await db.fetchall("SELECT notification_id FROM notification_outbox")
    assert len(outbox) == 1


@pytest.mark.asyncio
async def test_previewdaily_rejects_non_owner_and_group_chat():
    from bot.handlers.daily_ops import previewdaily_command

    db = await get_db()
    for uid, chat_id in ((2002, 2002), (1001, -100555)):
        update = _CommandUpdate(uid=uid, chat_id=chat_id)
        await previewdaily_command(update, _Context())
        assert len(update.message.replies) == 1
        text, markup = update.message.replies[0]
        assert markup is None
        visible = _plain(text).upper()
        assert "DAILY-PREVIEW-" not in visible
        assert "DAILY REPORT" not in visible
        if uid != 1001:
            assert "OWNER ONLY" in visible
        else:
            assert "PRIVATE CHAT REQUIRED" in visible
    for table in ("daily_reports", "notification_outbox", "notifications"):
        row = await db.fetchone("SELECT COUNT(*) c FROM %s" % table)
        assert int(row["c"]) == 0, table


@pytest.mark.asyncio
async def test_preview_buttons_work_without_saving_report_and_reject_other_users():
    from bot.handlers.callbacks import callback_router
    from bot.handlers.daily_ops import handle_daily_callback
    from reports.daily_report import build_daily_preview

    db = await get_db()
    preview = await build_daily_preview(1001)
    report_id = preview["report_id"]

    message = _Message(message_id=9500, chat_id=1001)
    await callback_router(
        _Update("daily:view:%s" % report_id, uid=1001, message=message),
        _Context(),
    )
    outputs = message.edits + message.replies
    assert outputs
    text, markup = outputs[-1]
    assert "OWNER-ONLY PREVIEW" in _plain(text).upper()
    assert [b.callback_data for b in _buttons(markup)][:2] == [
        "daily:view:%s" % report_id,
        "daily:download:%s" % report_id,
    ]

    download_message = _Message(message_id=9501, chat_id=1001)
    await callback_router(
        _Update("daily:download:%s" % report_id, uid=1001,
                message=download_message),
        _Context(),
    )
    assert len(download_message.documents) == 1
    doc = download_message.documents[0]
    assert doc["filename"] == "daily-report-%s.pdf" % preview["report_date"]
    body = doc["document"]
    assert body.startswith(b"%PDF")
    assert b"OWNER-ONLY PREVIEW" in body.upper()
    assert [b.callback_data for b in _buttons(doc["reply_markup"])][:1] == [
        "daily:view:%s" % report_id,
    ]

    denied_query = _Query(
        "daily:view:%s" % report_id, uid=2002,
        message=_Message(message_id=9502, chat_id=2002),
    )
    await handle_daily_callback(
        denied_query, _Context(), 2002, "daily:view:%s" % report_id,
    )
    denied_outputs = denied_query.message.edits + denied_query.message.replies
    assert denied_outputs
    assert "OWNER-ONLY PREVIEW" not in _plain(denied_outputs[-1][0]).upper()

    row = await db.fetchone("SELECT COUNT(*) c FROM daily_reports")
    assert int(row["c"]) == 0


@pytest.mark.asyncio
async def test_previewdaily_is_registered_and_listed_as_owner_command():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    main_source = (root / "main.py").read_text(encoding="utf-8")
    assert 'CommandHandler("previewdaily", previewdaily_command)' in main_source
    assert 'CommandHandler("help", help_command)' in main_source

    from bot.menu_v3.router import dispatch_v3
    from bot.menu_v3.user import command_entries

    owner_entries = command_entries(1001, is_admin_flag=True)
    owner_commands = " ".join(command for _label, command in owner_entries)
    assert "/previewdaily" in owner_commands
    assert any(label.startswith("📊") and "Daily report preview" in label
               for label, _command in owner_entries)
    assert "/engines" in owner_commands and "/admin" in owner_commands

    ordinary_entries = command_entries(2002, is_admin_flag=False)
    ordinary_commands = " ".join(command for _label, command in ordinary_entries)
    assert "/previewdaily" not in ordinary_commands
    for admin_command in ("/engines", "/benchmark", "/approve", "/backup",
                          "/lockdown", "/admin"):
        assert admin_command not in ordinary_commands

    # The Commands button in Help & Contact opens the same list, and /help
    # opens that screen directly.
    q_help = _Query("v3:help", uid=1001, message=_Message(chat_id=1001))
    await dispatch_v3(q_help, _Context(), 1001, "v3:help")
    help_markup = q_help.message.edits[-1][1] if q_help.message.edits else None
    assert any(b.callback_data == "v3:help:commands"
               for b in _buttons(help_markup or q_help.message.replies[-1][1]))

    q_cmd = _Query("v3:help:commands", uid=1001, message=_Message(chat_id=1001))
    await dispatch_v3(q_cmd, _Context(), 1001, "v3:help:commands")
    cmd_text = _plain(q_cmd.message.edits[-1][0] if q_cmd.message.edits
                      else q_cmd.message.replies[-1][0])
    assert "COMMANDS" in cmd_text.upper()
    assert "/previewdaily" in cmd_text
    assert "/engines" in cmd_text and "/backup" in cmd_text

    q_user = _Query("v3:help:commands", uid=2002, message=_Message(chat_id=2002))
    await dispatch_v3(q_user, _Context(), 2002, "v3:help:commands")
    user_text = _plain(q_user.message.edits[-1][0] if q_user.message.edits
                       else q_user.message.replies[-1][0])
    assert "/previewdaily" not in user_text
    assert "/engines" not in user_text
    assert "/scan" in user_text

    # /help itself opens the command list screen, not just the Help menu.
    from bot.handlers.basic_ops import help_command
    opened = {}
    from bot.menu_v3 import router as v3_router
    original_open = v3_router.open_screen

    async def fake_open(message, context, tg_id, callback):
        opened["callback"] = callback

    v3_router.open_screen = fake_open
    try:
        help_update = _CommandUpdate(uid=1001)
        await help_command(help_update, _Context())
    finally:
        v3_router.open_screen = original_open
    assert opened.get("callback") == "v3:help:commands"
