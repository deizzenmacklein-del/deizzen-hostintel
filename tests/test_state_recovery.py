"""Navigation state, honest failure status and restart recovery."""
import pytest

from config.settings import Config
from bot.ui import design
from bot.ui.formatting import plain
from database.db import get_db, now_iso


class FakeUser:
    def __init__(self, uid):
        self.id = uid
        self.username = "owner"
        self.full_name = "Owner"


class FakeMessage:
    def __init__(self):
        self.replies = []
        self.edits = []
        self.message_id = 1
        self.chat_id = 1

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        return self

    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        self.edits.append(("markup", reply_markup))
        return self

    async def reply_document(self, document=None, filename=None, **kwargs):
        return self


class FakeQuery:
    def __init__(self, data, uid):
        self.data = data
        self.from_user = FakeUser(uid)
        self.message = FakeMessage()
        self.answers = 0

    async def answer(self):
        self.answers += 1

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.message.edits.append((text, reply_markup))
        return self

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        self.message.edits.append(("markup", reply_markup))
        return self


class FakeCallbackUpdate:
    def __init__(self, data, uid):
        self.callback_query = FakeQuery(data, uid)


class FakeContext:
    def __init__(self):
        self.user_data = {}


def _visible(value):
    return design.unstyle(plain(value))


@pytest.fixture(autouse=True)
def owner(monkeypatch):
    monkeypatch.setattr(Config, "PRIMARY_OWNER_ID", 1001)
    return 1001


async def test_dashboard_replaces_the_tapped_screen():
    from bot.handlers.callbacks import callback_router

    update = FakeCallbackUpdate("user:menu", 1001)
    context = FakeContext()
    await callback_router(update, context)

    query = update.callback_query
    # The tapped message becomes the User Panel, not the Admin Panel.
    assert query.message.edits
    text = _visible(query.message.edits[-1][0])
    assert "USER ACCESS" in text
    assert "CONTROL CENTER" not in text
    assert query.message.replies == []


async def test_leaving_scan_mode_does_not_turn_chat_text_into_a_scan(monkeypatch):
    from bot.handlers import callbacks, text_router

    context = FakeContext()
    context.user_data.update({"scan_mode": "auto", "scan_cats": ["dns"]})
    update = FakeCallbackUpdate("user:menu", 1001)
    await callbacks.callback_router(update, context)
    assert "scan_mode" not in context.user_data
    assert "scan_cats" not in context.user_data

    called = []

    async def fake_scan_targets(update, context, targets):
        called.append(targets)

    monkeypatch.setattr(text_router, "scan_targets", fake_scan_targets)

    class TextUpdate:
        def __init__(self):
            self.effective_user = FakeUser(1001)
            self.message = FakeMessage()
            self.message.text = "hello, are you there?"

    update = TextUpdate()
    await text_router.text_router(update, context)
    assert called == []
    reply = _visible(update.message.replies[-1][0])
    assert "Open Host Scanner" in reply


async def test_failed_scan_is_stored_as_failed(monkeypatch):
    from bot.handlers import scan_run

    async def fake_scan(target, mode="auto", options=None, job_id=None, progress=None):
        return {
            "target": target, "host": target, "job_id": job_id,
            "status": "ERROR", "errors": ["Invalid target: bad host"],
        }

    monkeypatch.setattr(scan_run, "scan_host", fake_scan)
    update = type("FailedScanUpdate", (), {
        "effective_user": FakeUser(1001),
        "effective_message": FakeMessage(),
        "message": None,
    })()
    update.message = update.effective_message

    result = await scan_run.run_single_scan(update, FakeContext(), "bad host", "auto", [])
    assert result["status"] == "ERROR"

    db = await get_db()
    row = await db.fetchone("SELECT * FROM scan_jobs ORDER BY id DESC LIMIT 1")
    assert row["status"] == "FAILED"
    assert "Invalid target" in row["error"]

    visible = "\n".join(_visible(text) for text, _markup in update.message.edits)
    assert "SCAN FAILED" in visible
    assert "SCAN COMPLETED" not in visible
    replies = "\n".join(_visible(text) for text, _markup in update.message.replies)
    assert "HOST INTELLIGENCE REPORT" not in replies


def test_partial_scan_is_not_announced_as_a_full_success():
    from bot.handlers.scan_nav import scan_completion_summary

    text = scan_completion_summary({
        "status": "PARTIAL",
        "http": {"http_status": 200, "https_status": None, "server_header": "nginx"},
        "dns": {"A": {"values": ["203.0.113.10"]}},
        "ip": "203.0.113.10",
    })
    assert "PARTIAL EVIDENCE" in text
    assert "SUCCESSFULLY" not in text


async def test_recovery_marks_interrupted_scans_and_discoveries():
    from workers.scheduler import recover_interrupted_scans

    db = await get_db()
    now = now_iso()
    common = {
        "user_telegram_id": 1001,
        "status": "RUNNING",
        "created_at": now,
    }
    await db.insert("scan_jobs", {
        **common, "job_id": "SCAN-state-running", "scan_type": "HOST_SCAN",
        "target": "example.com",
    })
    await db.insert("scan_jobs", {
        **common, "job_id": "SCAN-state-done", "scan_type": "HOST_SCAN",
        "target": "example.com", "status": "COMPLETED",
    })
    await db.insert("discovery_sessions", {
        "session_id": "SCAN-state-discovery", "user_telegram_id": 1001,
        "target": "example.com", "status": "RUNNING", "created_at": now,
    })

    counts = await recover_interrupted_scans()
    assert counts["scans"] >= 1
    assert counts["discoveries"] >= 1

    running = await db.fetchone(
        "SELECT status, error FROM scan_jobs WHERE job_id='SCAN-state-running'"
    )
    assert running["status"] == "INTERRUPTED"
    assert "restart" in running["error"]
    done = await db.fetchone(
        "SELECT status FROM scan_jobs WHERE job_id='SCAN-state-done'"
    )
    assert done["status"] == "COMPLETED"
    session = await db.fetchone(
        "SELECT status FROM discovery_sessions WHERE session_id='SCAN-state-discovery'"
    )
    assert session["status"] == "INTERRUPTED"


async def test_recovery_reports_an_image_recovery_failure(monkeypatch, caplog):
    import image_scanner.store as image_store
    from workers.scheduler import recover_interrupted_scans

    async def broken():
        raise RuntimeError("image tables unavailable")

    monkeypatch.setattr(image_store, "mark_interrupted", broken)
    with caplog.at_level("WARNING", logger="workers.scheduler"):
        counts = await recover_interrupted_scans()

    # Startup must continue, but the failure must be visible in the log.
    assert counts["images"] == 0
    assert "Could not mark interrupted image scans" in caplog.text


async def test_reopening_a_running_scan_says_in_progress():
    from bot.handlers.callbacks import callback_router

    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": "SCAN-live-view", "user_telegram_id": 1001,
        "scan_type": "HOST_SCAN", "target": "example.com",
        "status": "RUNNING", "created_at": now_iso(),
    })
    update = FakeCallbackUpdate("scanview:SCAN-live-view:menu", 1001)
    await callback_router(update, FakeContext())

    edits = update.callback_query.message.edits
    text = _visible(edits[-1][0])
    assert "IN PROGRESS" in text
    assert "expired" not in text.lower()
    markup = edits[-1][1]
    labels = [button.text for row in markup.inline_keyboard for button in row]
    assert any("Cancel Scan" in label for label in labels)


async def test_reopening_an_interrupted_scan_is_not_called_expired():
    from bot.handlers.callbacks import callback_router

    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": "SCAN-stopped-view", "user_telegram_id": 1001,
        "scan_type": "HOST_SCAN", "target": "example.com",
        "status": "INTERRUPTED", "created_at": now_iso(),
    })
    update = FakeCallbackUpdate("scanview:SCAN-stopped-view:menu", 1001)
    await callback_router(update, FakeContext())

    text = _visible(update.callback_query.message.edits[-1][0])
    assert "INTERRUPTED" in text
    assert "service restarted" in text.lower()
    assert "expired" not in text.lower()


async def test_reopening_a_running_discovery_says_in_progress():
    from bot.handlers.callbacks import callback_router

    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": "SCAN-live-discovery", "user_telegram_id": 1001,
        "scan_type": "DISCOVERY", "target": "example.com",
        "status": "RUNNING", "created_at": now_iso(),
    })
    update = FakeCallbackUpdate("dscan:SCAN-live-discovery:menu", 1001)
    await callback_router(update, FakeContext())

    replies = update.callback_query.message.edits
    assert replies
    text = _visible(replies[-1][0])
    assert "DISCOVERY IN PROGRESS" in text
    assert "expired" not in text.lower()
    markup = replies[-1][1]
    labels = [button.text for row in markup.inline_keyboard for button in row]
    assert any("Cancel Discovery" in label for label in labels)


async def test_bulk_scan_stops_after_a_cancelled_target(monkeypatch):
    from bot.handlers import commands

    scanned = []

    async def fake_single(update, context, target, mode, cats):
        scanned.append(target)
        return {"status": "CANCELLED", "job_id": f"SCAN-{target}"}

    monkeypatch.setattr(commands, "run_single_scan", fake_single)

    class BulkUpdate:
        def __init__(self):
            self.effective_user = FakeUser(1001)
            self.message = FakeMessage()

    update = BulkUpdate()
    await commands.run_bulk_scan(update, FakeContext(), ["one.example", "two.example"], "auto", [])
    assert scanned == ["one.example"]
    replies = "\n".join(_visible(text) for text, _markup in update.message.replies)
    assert "BULK SCAN STOPPED" in replies
    assert "TARGETS NOT SCANNED: 1" in replies


async def test_discovery_overview_error_stops_before_candidates(monkeypatch):
    from bot.handlers import discover_ops
    from scanner.host_scanner import host_scanner

    async def fake_scan(target, mode="auto", options=None, job_id=None, progress=None):
        return {
            "target": target, "host": target, "job_id": job_id,
            "status": "ERROR",
            "errors": ["Private/blocked IP - scan aborted for safety"],
        }

    async def unexpected_discovery(*args, **kwargs):
        raise AssertionError("discovery must not run for a blocked target")

    monkeypatch.setattr(host_scanner, "scan_host", fake_scan)
    monkeypatch.setattr(discover_ops, "discover_subdomains", unexpected_discovery)

    class DiscoveryUpdate:
        def __init__(self):
            self.effective_user = FakeUser(1001)
            self.effective_message = FakeMessage()
            self.message = self.effective_message

    update = DiscoveryUpdate()
    await discover_ops.run_discovery(update, FakeContext(), "blocked.example")

    text = "\n".join(_visible(item[0]) for item in update.message.edits)
    assert "DISCOVERY FAILED" in text
    assert "No discovery report was stored." in _visible(
        update.message.edits[-1][0]
    )

    db = await get_db()
    row = await db.fetchone("SELECT * FROM scan_jobs ORDER BY id DESC LIMIT 1")
    assert row["scan_type"] == "DISCOVERY"
    assert row["status"] == "FAILED"


async def test_stale_admin_prompt_does_not_block_host_scan(monkeypatch):
    from bot.handlers import callbacks, text_router

    context = FakeContext()
    context.user_data["admin_ua_mode"] = "add_admin"
    update = FakeCallbackUpdate("scan:auto", 1001)
    await callbacks.callback_router(update, context)
    assert "admin_ua_mode" not in context.user_data
    assert context.user_data.get("scan_mode") == "auto"

    scanned = []

    async def fake_scan_targets(update, context, targets):
        scanned.append(targets)

    monkeypatch.setattr(text_router, "scan_targets", fake_scan_targets)

    class TextUpdate:
        def __init__(self):
            self.effective_user = FakeUser(1001)
            self.message = FakeMessage()
            self.message.text = "example.com"

    text_update = TextUpdate()
    await text_router.text_router(text_update, context)
    assert scanned == [["example.com"]]
    assert not any(
        "telegram_id | permissions" in _visible(text)
        for text, _markup in text_update.message.replies
    )

    # Even if both modes exist, an armed scan mode wins over a stale admin prompt.
    context.user_data.update({"admin_ua_mode": "add_admin", "scan_mode": "auto"})
    text_update = TextUpdate()
    await text_router.text_router(text_update, context)
    assert scanned[-1] == ["example.com"]
    assert "admin_ua_mode" not in context.user_data


async def test_start_clears_stale_admin_prompt():
    from bot.handlers import start as start_module

    context = FakeContext()
    context.user_data.update({
        "admin_ua_mode": "add_admin", "admin_sys_mode": "announcement",
        "admin_msg_mode": "broadcast",
    })

    class StartUpdate:
        def __init__(self):
            self.effective_user = FakeUser(1001)
            self.message = FakeMessage()
            self.effective_chat = None

    start_module._last_welcome.pop(1001, None)
    try:
        await start_module.start_command(StartUpdate(), context)
    finally:
        start_module._last_welcome.pop(1001, None)
    assert "admin_ua_mode" not in context.user_data
    assert "admin_sys_mode" not in context.user_data
    assert "admin_msg_mode" not in context.user_data


async def test_active_admin_without_user_row_can_run_host_scan(monkeypatch):
    from bot.handlers import commands

    db = await get_db()
    admin_id = 9501
    await db.execute("DELETE FROM users WHERE telegram_id=?", (admin_id,))
    await db.execute("DELETE FROM administrators WHERE telegram_id=?", (admin_id,))
    await db.execute(
        "INSERT INTO administrators (telegram_id, is_primary_owner, permissions, active, appointed_at) "
        "VALUES (?,?,?,?,?)",
        (admin_id, 0, "scan_management", 1, "2026-01-01T00:00:00+00:00"),
    )
    scanned = []

    async def fake_single(update, context, target, mode, cats):
        scanned.append(target)
        return {"status": "COMPLETED", "job_id": "SCAN-admin"}

    monkeypatch.setattr(commands, "run_single_scan", fake_single)

    class ScanUpdate:
        def __init__(self):
            self.effective_user = FakeUser(admin_id)
            self.message = FakeMessage()
            self.effective_message = self.message

    try:
        update = ScanUpdate()
        await commands.scan_targets(update, FakeContext(), ["example.com"])
        assert scanned == ["example.com"]
        assert not any(
            "access not allowed" in _visible(text).lower()
            for text, _markup in update.message.replies
        )
    finally:
        await db.execute("DELETE FROM administrators WHERE telegram_id=?", (admin_id,))
        await db.execute("DELETE FROM users WHERE telegram_id=?", (admin_id,))
