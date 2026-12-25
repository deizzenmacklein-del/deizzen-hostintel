from unittest.mock import AsyncMock, MagicMock

import pytest

from bot.handlers.start import start_command
from bot.handlers.callbacks import callback_router


class FakeUser:
    def __init__(self, uid, username="u", full_name="User"):
        self.id = uid
        self.username = username
        self.full_name = full_name


class FakeMessage:
    def __init__(self):
        self.replies = []
        self.message_id = 1
        self.chat_id = 1
    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append(text)
        return self
    async def reply_document(self, document=None, filename=None, **kwargs):
        self.replies.append(f"document:{filename}")
        return self
    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.replies.append(text)
        return self


class FakeUpdate:
    def __init__(self, uid):
        self.effective_user = FakeUser(uid)
        self.message = FakeMessage()


class FakeContext:
    def __init__(self):
        self.user_data = {}
        self.bot = MagicMock()
        self.bot.send_message = AsyncMock()


async def test_start_primary_owner():
    from config.settings import Config
    Config.PRIMARY_OWNER_ID = 1001
    upd = FakeUpdate(1001)
    ctx = FakeContext()
    await start_command(upd, ctx)
    assert any("Great to have you on DEIZZEN HOSTINTEL" in r for r in upd.message.replies)


async def test_start_pending_user():
    upd = FakeUpdate(5005)
    ctx = FakeContext()
    await start_command(upd, ctx)
    assert any("REQUEST RECEIVED" in r for r in upd.message.replies)
    assert any("Awaiting approval" in r for r in upd.message.replies)
    assert any("Hello TestUser" in r for r in upd.message.replies)
    assert any("https://t.me/deizzen" in r for r in upd.message.replies)


class FakeQuery:
    def __init__(self, data, uid):
        self.data = data
        self.from_user = FakeUser(uid)
        self.message = FakeMessage()
        self.edits = self.message.replies
    async def answer(self):
        pass
    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.edits.append(text)
    async def reply_document(self, document=None, filename=None, **kwargs):
        self.message.replies.append(f"document:{filename}")
        return self


class FakeCallbackUpdate:
    def __init__(self, data, uid):
        self.callback_query = FakeQuery(data, uid)


async def test_callback_unauthorized_admin():
    upd = FakeCallbackUpdate("admin:menu", 9999)
    ctx = FakeContext()
    await callback_router(upd, ctx)
    from bot.ui import design
    assert any(
        "administrators only" in design.unstyle(e).lower()
        or "administrator only" in design.unstyle(e).lower()
        for e in upd.callback_query.edits
    )


async def test_callback_direct_scan_auto_unauthorized():
    upd = FakeCallbackUpdate("scan:auto", 9999)
    ctx = FakeContext()
    await callback_router(upd, ctx)
    from bot.ui import design
    assert any(
        "access denied" in design.unstyle(e).lower()
        or "access not allowed" in design.unstyle(e).lower()
        for e in upd.callback_query.edits
    )


async def test_callback_direct_admin_action_unauthorized():
    upd = FakeCallbackUpdate("admin:scans", 9999)
    ctx = FakeContext()
    await callback_router(upd, ctx)
    from bot.ui import design
    assert any(
        "administrators only" in design.unstyle(e).lower()
        or "administrator only" in design.unstyle(e).lower()
        for e in upd.callback_query.edits
    )


async def _store_test_scan(job_id="JOBVIEW", owner=1001):
    from bot.scan_cache import store_scan, clear_cache
    clear_cache()
    scan = {"host": "example.com", "status": "SUCCESS", "http": {}, "ip": "1.2.3.4",
            "ip_intel": {}, "dns": {}, "cdn": {}, "server_tech": {}, "coverage": {},
            "errors": []}
    store_scan(job_id, "HOST_SCAN", scan, report_text="r", summary="s", user_id=owner)
    return job_id


async def test_scanview_authorized_owner():
    from config.settings import Config
    Config.PRIMARY_OWNER_ID = 1001
    job_id = await _store_test_scan("JOBOWNER", 1001)
    upd = FakeCallbackUpdate(f"scanview:{job_id}:menu", 1001)
    ctx = FakeContext()
    await callback_router(upd, ctx)
    from bot.ui import design
    edits = upd.callback_query.edits
    assert edits
    assert not any("unauthorized" in design.unstyle(e).lower() or "access denied" in design.unstyle(e).lower() for e in edits)
    assert any("example.com" in design.unstyle(e).lower() for e in edits)


async def test_scanview_unauthorized_user():
    from config.settings import Config
    Config.PRIMARY_OWNER_ID = 1001
    job_id = await _store_test_scan("JOBUNAUTH", 1001)
    upd = FakeCallbackUpdate(f"scanview:{job_id}:menu", 9999)
    ctx = FakeContext()
    await callback_router(upd, ctx)
    from bot.ui import design
    assert any("unauthorized" in design.unstyle(e).lower() or "access denied" in design.unstyle(e).lower() for e in upd.callback_query.edits)


async def test_scanview_owner_access():
    from config.settings import Config
    Config.PRIMARY_OWNER_ID = 1001
    job_id = await _store_test_scan("JOBOWNER2", 2000)
    upd = FakeCallbackUpdate(f"scanview:{job_id}:menu", 1001)
    ctx = FakeContext()
    await callback_router(upd, ctx)
    from bot.ui import design
    edits = upd.callback_query.edits
    assert edits
    assert not any("unauthorized" in design.unstyle(e).lower() or "access denied" in design.unstyle(e).lower() for e in edits)


async def test_scanview_delegated_admin_access():
    from config.settings import Config
    from database.db import get_db
    Config.PRIMARY_OWNER_ID = 1001
    db = await get_db()
    await db.execute("INSERT OR IGNORE INTO administrators (telegram_id, is_primary_owner, permissions, active, appointed_at) VALUES (?,?,?,?,?)",
                     (2002, 0, "scan_management,reports_analytics", 1, "2026-01-01T00:00:00+00:00"))
    await db.execute("UPDATE administrators SET active=1, permissions=? WHERE telegram_id=?",
                     ("scan_management,reports_analytics", 2002))
    job_id = await _store_test_scan("JOBADMIN", 3000)
    upd = FakeCallbackUpdate(f"scanview:{job_id}:menu", 2002)
    ctx = FakeContext()
    await callback_router(upd, ctx)
    from bot.ui import design
    edits = upd.callback_query.edits
    assert edits
    assert not any("unauthorized" in design.unstyle(e).lower() or "access denied" in design.unstyle(e).lower() for e in edits)


async def test_scanview_tampered_job_id():
    from config.settings import Config
    Config.PRIMARY_OWNER_ID = 1001
    upd = FakeCallbackUpdate("scanview:BAD ID:menu", 1001)
    ctx = FakeContext()
    await callback_router(upd, ctx)
    from bot.ui import design
    assert any("invalid" in design.unstyle(e).lower() or "denied" in design.unstyle(e).lower() for e in upd.callback_query.edits)


async def test_scanview_nonexistent_scan():
    from config.settings import Config
    Config.PRIMARY_OWNER_ID = 1001
    upd = FakeCallbackUpdate("scanview:JOBNOPE:menu", 1001)
    ctx = FakeContext()
    await callback_router(upd, ctx)
    from bot.ui import design
    assert any("not found" in design.unstyle(e).lower() or "expired" in design.unstyle(e).lower() for e in upd.callback_query.edits)


async def test_scanview_expired_scan():
    from config.settings import Config
    from bot.scan_cache import clear_cache
    Config.PRIMARY_OWNER_ID = 1001
    clear_cache()
    upd = FakeCallbackUpdate("scanview:JOBEXPIRED:menu", 1001)
    ctx = FakeContext()
    await callback_router(upd, ctx)
    from bot.ui import design
    assert any("not found" in design.unstyle(e).lower() or "expired" in design.unstyle(e).lower() for e in upd.callback_query.edits)


async def test_export_unauthorized_user():
    from config.settings import Config
    Config.PRIMARY_OWNER_ID = 1001
    job_id = await _store_test_scan("JOBEXPORT", 1001)
    upd = FakeCallbackUpdate(f"export:{job_id}:pdf", 9999)
    ctx = FakeContext()
    await callback_router(upd, ctx)
    from bot.ui import design
    assert any("unauthorized" in design.unstyle(e).lower() or "access denied" in design.unstyle(e).lower() or "not available" in design.unstyle(e).lower() for e in upd.callback_query.edits)


async def test_export_authorized_owner():
    from config.settings import Config
    Config.PRIMARY_OWNER_ID = 1001
    job_id = await _store_test_scan("JOBEXPORT2", 1001)
    upd = FakeCallbackUpdate(f"export:{job_id}:pdf", 1001)
    ctx = FakeContext()
    await callback_router(upd, ctx)
    from bot.ui import design
    edits = upd.callback_query.edits
    assert not any("unauthorized" in design.unstyle(e).lower() or "access denied" in design.unstyle(e).lower() or "not available" in design.unstyle(e).lower() for e in edits)
    assert any(str(e).startswith("document:JOBEXPORT2.pdf") for e in edits)


async def test_scan_admin_without_user_record_allowed():
    from config.settings import Config
    from database.db import get_db
    from bot.ui import design
    Config.PRIMARY_OWNER_ID = 1001
    admin_id = 2100
    db = await get_db()
    await db.execute("DELETE FROM users WHERE telegram_id=?", (admin_id,))
    await db.execute("DELETE FROM administrators WHERE telegram_id=?", (admin_id,))
    await db.execute(
        "INSERT INTO administrators (telegram_id, is_primary_owner, permissions, active, appointed_at) VALUES (?,?,?,?,?)",
        (admin_id, 0, "scan_management", 1, "2026-01-01T00:00:00+00:00"),
    )
    try:
        upd = FakeCallbackUpdate("scan:auto", admin_id)
        ctx = FakeContext()
        await callback_router(upd, ctx)
        edits = [design.unstyle(e).lower() for e in upd.callback_query.edits]
        assert edits
        assert not any("access denied" in e or "access not allowed" in e for e in edits)
        assert any("automatic scan" in e for e in edits)
    finally:
        await db.execute("DELETE FROM administrators WHERE telegram_id=?", (admin_id,))


async def test_scan_primary_owner_without_user_record_allowed():
    from config.settings import Config
    from database.db import get_db
    from bot.ui import design
    owner_id = 3101
    previous_owner = Config.PRIMARY_OWNER_ID
    db = await get_db()
    await db.execute("DELETE FROM users WHERE telegram_id=?", (owner_id,))
    Config.PRIMARY_OWNER_ID = owner_id
    try:
        upd = FakeCallbackUpdate("scan:auto", owner_id)
        ctx = FakeContext()
        await callback_router(upd, ctx)
        edits = [design.unstyle(e).lower() for e in upd.callback_query.edits]
        assert edits
        assert not any("access denied" in e or "access not allowed" in e for e in edits)
        assert any("automatic scan" in e for e in edits)
    finally:
        Config.PRIMARY_OWNER_ID = previous_owner


async def _make_admin(uid, state=None, active=1):
    """Create an administrator row, with an optional users row and state."""
    from database.db import get_db
    from security.auth import create_user
    db = await get_db()
    await db.execute("DELETE FROM users WHERE telegram_id=?", (uid,))
    await db.execute("DELETE FROM administrators WHERE telegram_id=?", (uid,))
    if state is not None:
        await create_user(uid, username=f"u{uid}", display_name=f"User {uid}")
        await db.execute("UPDATE users SET state=? WHERE telegram_id=?", (state, uid))
    await db.execute(
        "INSERT INTO administrators (telegram_id, is_primary_owner, permissions, active, appointed_at) VALUES (?,?,?,?,?)",
        (uid, 0, "scan_management,reports_analytics,user_management", active, "2026-01-01T00:00:00+00:00"),
    )
    return db


async def _drop_account(db, uid):
    await db.execute("DELETE FROM users WHERE telegram_id=?", (uid,))
    await db.execute("DELETE FROM administrators WHERE telegram_id=?", (uid,))


@pytest.mark.parametrize("state", ["BLOCKED", "SUSPENDED", "REVOKED", "REJECTED"])
async def test_scan_denied_state_admin_denied(state):
    """An active administrator record must not override a denied account state."""
    from config.settings import Config
    from bot.ui import design
    Config.PRIMARY_OWNER_ID = 1001
    admin_id = 2200
    db = await _make_admin(admin_id, state=state, active=1)
    try:
        row = await db.fetchone("SELECT active FROM administrators WHERE telegram_id=?", (admin_id,))
        assert row["active"] == 1
        upd = FakeCallbackUpdate("scan:auto", admin_id)
        await callback_router(upd, FakeContext())
        edits = [design.unstyle(e).lower() for e in upd.callback_query.edits]
        assert edits
        assert any("access denied" in e or "access not allowed" in e for e in edits)
        assert any(state.lower() in e for e in edits)
        assert not any("automatic scan" in e for e in edits)
    finally:
        await _drop_account(db, admin_id)


async def test_scan_inactive_admin_without_user_record_denied():
    from config.settings import Config
    from bot.ui import design
    Config.PRIMARY_OWNER_ID = 1001
    admin_id = 2201
    db = await _make_admin(admin_id, state=None, active=0)
    try:
        upd = FakeCallbackUpdate("scan:auto", admin_id)
        await callback_router(upd, FakeContext())
        edits = [design.unstyle(e).lower() for e in upd.callback_query.edits]
        assert any("not_registered" in e or "access denied" in e for e in edits)
        assert not any("automatic scan" in e for e in edits)
    finally:
        await _drop_account(db, admin_id)


async def test_scan_admin_denied_during_lockdown():
    from config.settings import Config
    from bot.ui import design
    Config.PRIMARY_OWNER_ID = 1001
    admin_id = 2202
    db = await _make_admin(admin_id, state="APPROVED", active=1)
    await db.execute("INSERT OR REPLACE INTO lockdown_state (id, active) VALUES (1, 1)")
    try:
        upd = FakeCallbackUpdate("scan:auto", admin_id)
        await callback_router(upd, FakeContext())
        edits = [design.unstyle(e).lower() for e in upd.callback_query.edits]
        assert edits
        assert any("lockdown" in e for e in edits)
        assert not any("automatic scan" in e for e in edits)
    finally:
        await db.execute("UPDATE lockdown_state SET active=0 WHERE id=1")
        await _drop_account(db, admin_id)


async def test_scanview_blocked_admin_denied():
    from config.settings import Config
    from bot.ui import design
    Config.PRIMARY_OWNER_ID = 1001
    admin_id = 2203
    db = await _make_admin(admin_id, state="BLOCKED", active=1)
    job_id = await _store_test_scan("JOBBLOCKADMIN", 1001)
    try:
        upd = FakeCallbackUpdate(f"scanview:{job_id}:menu", admin_id)
        await callback_router(upd, FakeContext())
        edits = [design.unstyle(e).lower() for e in upd.callback_query.edits]
        assert edits
        assert any("access denied" in e or "access not allowed" in e for e in edits)
        assert any("blocked" in e for e in edits)
        assert not any("example.com" in e for e in edits)
    finally:
        await _drop_account(db, admin_id)


async def test_export_blocked_admin_denied():
    from config.settings import Config
    from bot.ui import design
    Config.PRIMARY_OWNER_ID = 1001
    admin_id = 2204
    db = await _make_admin(admin_id, state="BLOCKED", active=1)
    job_id = await _store_test_scan("JOBEXPORTBLOCK", 1001)
    try:
        upd = FakeCallbackUpdate(f"export:{job_id}:pdf", admin_id)
        await callback_router(upd, FakeContext())
        edits = [design.unstyle(e).lower() for e in upd.callback_query.edits]
        assert edits
        assert any("access denied" in e or "access not allowed" in e for e in edits)
        assert not any(str(e).startswith("document:") for e in edits)
    finally:
        await _drop_account(db, admin_id)


async def test_scan_primary_owner_exempt_from_denied_state():
    """The configured primary owner keeps the existing exemption."""
    from config.settings import Config
    from database.db import get_db
    from security.auth import create_user
    from bot.ui import design
    owner_id = 3201
    previous_owner = Config.PRIMARY_OWNER_ID
    db = await get_db()
    await _drop_account(db, owner_id)
    await create_user(owner_id, username="owner", display_name="Owner")
    await db.execute("UPDATE users SET state='BLOCKED' WHERE telegram_id=?", (owner_id,))
    Config.PRIMARY_OWNER_ID = owner_id
    try:
        upd = FakeCallbackUpdate("scan:auto", owner_id)
        await callback_router(upd, FakeContext())
        edits = [design.unstyle(e).lower() for e in upd.callback_query.edits]
        assert edits
        assert not any("access denied" in e or "access not allowed" in e for e in edits)
        assert any("automatic scan" in e for e in edits)
    finally:
        Config.PRIMARY_OWNER_ID = previous_owner
        await _drop_account(db, owner_id)


async def test_scan_approved_admin_without_user_record_allowed():
    from config.settings import Config
    from database.db import get_db
    from bot.ui import design
    Config.PRIMARY_OWNER_ID = 1001
    admin_id = 2205
    db = await get_db()
    await _drop_account(db, admin_id)
    await db.execute(
        "INSERT INTO administrators (telegram_id, is_primary_owner, permissions, active, appointed_at) VALUES (?,?,?,?,?)",
        (admin_id, 0, "scan_management", 1, "2026-01-01T00:00:00+00:00"),
    )
    try:
        upd = FakeCallbackUpdate("scan:custom", admin_id)
        await callback_router(upd, FakeContext())
        edits = [design.unstyle(e).lower() for e in upd.callback_query.edits]
        assert edits
        assert not any("access denied" in e or "access not allowed" in e for e in edits)
        assert any("scan categories" in e for e in edits)
    finally:
        await _drop_account(db, admin_id)


async def test_user_panel_admin_without_user_record_allowed():
    """The dashboard User Panel button works for an admin without a users row."""
    from config.settings import Config
    from bot.ui import design
    Config.PRIMARY_OWNER_ID = 1001
    admin_id = 2207
    db = await _make_admin(admin_id, state=None, active=1)
    try:
        upd = FakeCallbackUpdate("user:menu", admin_id)
        await callback_router(upd, FakeContext())
        edits = [design.unstyle(e).lower() for e in upd.callback_query.edits]
        assert edits
        assert not any("access denied" in e or "access not allowed" in e for e in edits)
        assert any("control center" in e or "user access" in e for e in edits)
    finally:
        await _drop_account(db, admin_id)


async def test_set_user_state_deactivates_admin_record():
    from security.auth import set_user_state, get_admin
    admin_id = 2206
    db = await _make_admin(admin_id, state="APPROVED", active=1)
    try:
        await set_user_state(admin_id, "BLOCKED", actor_id=1001, reason="test block")
        row = await db.fetchone("SELECT active FROM administrators WHERE telegram_id=?", (admin_id,))
        assert row["active"] == 0
        assert await get_admin(admin_id) is None
    finally:
        await _drop_account(db, admin_id)


async def test_restore_command_restores_admin_permissions():
    """A temporary restriction keeps the permissions, and /restore brings them back."""
    from config.settings import Config
    from security.auth import get_admin, get_user_state, set_user_state
    from bot.handlers.commands import restore_command
    from bot.ui import design
    Config.PRIMARY_OWNER_ID = 1001
    target = 2300
    db = await _make_admin(target, state="APPROVED", active=1)
    try:
        await set_user_state(target, "BLOCKED", actor_id=1001, reason="test block")
        paused = await db.fetchone("SELECT * FROM administrators WHERE telegram_id=?", (target,))
        assert paused["active"] == 0
        assert paused["removed_at"] is None
        assert paused["permissions"] == "scan_management,reports_analytics,user_management"
        assert await get_admin(target) is None

        upd = FakeUpdate(1001)
        ctx = FakeContext()
        ctx.args = [str(target)]
        await restore_command(upd, ctx)

        assert await get_user_state(target) == "APPROVED"
        admin = await get_admin(target)
        assert admin is not None
        assert admin["permissions"] == "scan_management,reports_analytics,user_management"
        assert any("restored" in design.unstyle(r).lower() for r in upd.message.replies)
    finally:
        await _drop_account(db, target)


async def test_restore_command_does_not_make_ordinary_user_admin():
    """An ordinary user gets access back, but no administrator row."""
    from config.settings import Config
    from database.db import get_db
    from security.auth import create_user, get_user_state, is_admin, set_user_state
    from bot.handlers.commands import restore_command
    Config.PRIMARY_OWNER_ID = 1001
    target = 2301
    db = await get_db()
    await _drop_account(db, target)
    try:
        await create_user(target, username="plain", display_name="Plain User")
        await set_user_state(target, "APPROVED", actor_id=1001, reason="approved")
        await set_user_state(target, "BLOCKED", actor_id=1001, reason="test block")

        upd = FakeUpdate(1001)
        ctx = FakeContext()
        ctx.args = [str(target)]
        await restore_command(upd, ctx)

        assert await get_user_state(target) == "APPROVED"
        assert not await is_admin(target)
        row = await db.fetchone("SELECT * FROM administrators WHERE telegram_id=?", (target,))
        assert row is None
    finally:
        await _drop_account(db, target)


async def test_restore_skips_permanently_removed_admin():
    """A removed administrator is not restored by an approval."""
    from security.auth import get_admin, remove_admin, set_user_state
    target = 2302
    db = await _make_admin(target, state="APPROVED", active=1)
    try:
        ok, _ = await remove_admin(target, 1001)
        assert ok
        await set_user_state(target, "BLOCKED", actor_id=1001, reason="test block")
        await set_user_state(target, "APPROVED", actor_id=1001, reason="restored")
        assert await get_admin(target) is None
        row = await db.fetchone("SELECT * FROM administrators WHERE telegram_id=?", (target,))
        assert row["active"] == 0
        assert row["removed_at"] is not None
    finally:
        await _drop_account(db, target)


async def test_scan_pending_user_still_denied():
    from config.settings import Config
    from database.db import get_db
    from security.auth import create_user
    from bot.ui import design
    Config.PRIMARY_OWNER_ID = 1001
    pending_id = 4001
    db = await get_db()
    await db.execute("DELETE FROM users WHERE telegram_id=?", (pending_id,))
    await db.execute("DELETE FROM administrators WHERE telegram_id=?", (pending_id,))
    await create_user(pending_id, username="pending", display_name="Pending User")
    try:
        upd = FakeCallbackUpdate("scan:auto", pending_id)
        ctx = FakeContext()
        await callback_router(upd, ctx)
        edits = [design.unstyle(e).lower() for e in upd.callback_query.edits]
        assert any("access denied" in e or "access not allowed" in e for e in edits)
        assert any("pending" in e for e in edits)
    finally:
        await db.execute("DELETE FROM users WHERE telegram_id=?", (pending_id,))


async def test_host_scan_flow_sends_the_new_report(monkeypatch):
    from bot.handlers import scan_run
    from bot.ui import design
    from bot.ui.formatting import plain

    async def fake_scan(target, mode="auto", options=None, job_id=None, progress=None):
        return {
            "target": target,
            "host": target,
            "timestamp": "2026-12-12T00:00:00Z",
            "status": "SUCCESS",
            "ip": "93.184.216.34",
            "dns": {
                "A": {"values": ["93.184.216.34"], "ttl": 300, "error": None},
                "AAAA": {"values": [], "ttl": None, "error": "NO_ANSWER"},
                "dnssec": {"status": "DNSSEC NOT ENABLED", "reason": "no DNSKEY and no DS"},
            },
            "ip_intel": {"country": "US", "isp": "Test ISP", "org": "Test Org",
                         "asn": "AS1 Test Org", "hosting": True},
            "http": {"http_status": 200, "https_status": 200,
                     "final_url": "https://example.com/", "server_header": "nginx",
                     "security_headers": {"present": [], "missing": []}, "errors": []},
            "tls_version": "TLSv1.3",
            "certificate_status": "CERTIFICATE VALID",
            "cert_not_after": "Feb 22 23:53:08 2027 GMT",
            "cert_remaining_days": 72,
            "sni": "example.com",
            "cdn": {"provider": "cloudflare", "classification": "CONFIRMED"},
            "server_tech": {"technologies": ["Nginx"], "confidence": "HIGH"},
            "ports": [
                {"port": 443, "transport": "TCP", "status": "OPEN", "service": "HTTPS",
                 "product": None, "version": None},
            ],
            "subdomains": {
                "candidates": [{"host": "www.example.com", "status": "LIVE"}],
                "confirmed": ["www.example.com"],
            },
            "coverage": {"dns": "COMPLETED", "http": "COMPLETED"},
            "errors": [],
        }

    monkeypatch.setattr(scan_run, "scan_host", fake_scan)
    upd = FakeUpdate(1001)
    ctx = FakeContext()
    await scan_run.run_single_scan(upd, ctx, "example.com", "auto", [])
    text = "\n".join(upd.message.replies)
    visible = design.unstyle(plain(text))
    assert "HOST INTELLIGENCE REPORT" in visible
    assert "SNI: example.com" in visible
    assert "OPEN: 443" in visible
    assert "www.example.com" in visible
    assert "SECURITY HEADERS" not in visible.upper()
    assert "POWERED BY DEIZZEN 001" in visible


async def test_verified_isp_ledger_finding_sends_one_separate_alert(monkeypatch):
    from bot.handlers import scan_run
    from bot.ui import design
    from bot.ui.formatting import plain

    async def fake_scan(target, mode="auto", options=None, job_id=None, progress=None):
        return {
            "target": target, "host": target,
            "timestamp": "2026-12-12T00:00:00Z", "status": "SUCCESS",
            "ip": "93.184.216.34",
            "dns": {"A": {"values": ["93.184.216.34"], "error": None},
                    "AAAA": {"values": [], "error": "NO_ANSWER"},
                    "dnssec": {"status": "DNSSEC NOT ENABLED", "reason": "no DNSKEY"}},
            "ip_intel": {"country": "US", "isp": "Test ISP"},
            "http": {"http_status": 200, "https_status": 200,
                     "final_url": "https://wattex.com/", "errors": []},
            "subdomains": {"candidates": [], "confirmed": []},
            "isp_ledger": {
                "host": "wattex.ispledger.com", "verified": True,
                "verified_via": "https", "http_status": 200,
                "final_url": "https://wattex.ispledger.com/",
                "redirects": [],
            },
            "coverage": {}, "errors": [],
        }

    monkeypatch.setattr(scan_run, "scan_host", fake_scan)
    upd = FakeUpdate(1001)
    ctx = FakeContext()

    await scan_run.run_single_scan(upd, ctx, "wattex.com", "auto", [])
    alerts = [
        r for r in upd.message.replies
        if "ADDITIONAL HOST FINDING" in design.unstyle(plain(r))
    ]
    assert len(alerts) == 1
    alert = design.unstyle(plain(alerts[0]))
    assert "A successful HTTP response was detected." in alert
    assert "Further investigation is recommended." in alert
    assert "wattex.ispledger.com" not in alert

    # A repeated scan of the same verified finding does not alert again.
    await scan_run.run_single_scan(upd, ctx, "wattex.com", "auto", [])
    alerts = [
        r for r in upd.message.replies
        if "ADDITIONAL HOST FINDING" in design.unstyle(plain(r))
    ]
    assert len(alerts) == 1
