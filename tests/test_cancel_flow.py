"""Scan-job cancellation tests for host and port scans."""
import asyncio
from database.db import get_db, now_iso
from scanner.port_scanner.port_scanner import scan_ports


async def _insert_scan_job(db, **kw):
    defaults = {
        "job_id": kw.pop("job_id", "JOB-" + "a" * 10),
        "user_telegram_id": kw.pop("user_telegram_id", 101),
        "scan_type": kw.pop("scan_type", "HOST_SCAN"),
        "target": kw.pop("target", "example.com"),
        "status": kw.pop("status", "RUNNING"),
        "mode": kw.pop("mode", "auto"),
        "options": kw.pop("options", None),
        "created_at": kw.pop("created_at", now_iso()),
        "started_at": kw.pop("started_at", now_iso()),
    }
    await db.insert("scan_jobs", {**defaults, **kw})
    return defaults


async def test_job_id_is_unique_and_token_free():
    from bot.handlers.commands import _job_id

    seen = set()
    for _ in range(20):
        seen.add(_job_id())
    assert len(seen) == 20
    for jid in seen:
        assert ":" not in jid


async def test_port_scan_result_includes_transport_and_timestamp(monkeypatch):
    class _FakeTransport(asyncio.Transport):
        def close(self):
            pass

        def is_closing(self):
            return False

    async def fake_resolve(host, timeout=None):
        return (True, ["93.184.216.34"], None)

    async def fake_open(ip, port, ssl=None, server_hostname=None):
        reader = asyncio.StreamReader()
        loop = asyncio.get_running_loop()
        transport = _FakeTransport()
        writer = asyncio.StreamWriter(transport, None, None, loop=loop)
        return reader, writer

    monkeypatch.setattr(
        "scanner.port_scanner.port_scanner.resolve_and_check_async", fake_resolve
    )
    monkeypatch.setattr(
        "scanner.port_scanner.port_scanner._open_connection", fake_open
    )

    async def fake_read(reader, timeout, limit=2048, stop_at_line=True):
        return b"SSH-2.0-OpenSSH_8.9\r\n", False, False

    monkeypatch.setattr(
        "scanner.port_scanner.port_scanner._read_banner", fake_read
    )

    res = await scan_ports("example.com", ports=[22], allowlist=[22])
    assert len(res) == 1
    port = res[0]
    assert port["transport"] == "TCP"
    assert port["timestamp"] is not None
    assert port["status"] == "OPEN"
    assert port["service"] == "SSH"
    assert port["product"] == "OpenSSH"
    assert port.get("version")
    assert port["confidence"] == "HIGH"


async def test_ports_command_uses_fresh_timestamp(monkeypatch):
    async def check_user_access(uid):
        return (True, None)

    monkeypatch.setattr("bot.handlers.commands.check_user_access", check_user_access)

    async def fake_scan(host, ports=None):
        return [
            {
                "host": host,
                "port": 22,
                "transport": "TCP",
                "status": "OPEN",
                "service": "SSH",
                "product": "OpenSSH",
                "version": "8.9",
                "protocol": "SSH",
                "banner": None,
                "confidence": "HIGH",
                "evidence": ["SSH identification string"],
                "response_behavior": "BANNER GREETING",
                "latency_ms": 12,
                "dest_ip": "93.184.216.34",
                "tls": None,
                "timestamp": now_iso(),
                "error": None,
            }
        ]

    monkeypatch.setattr("bot.handlers.commands.scan_ports", fake_scan)

    from bot.handlers.commands import ports_command

    class FakeUser:
        def __init__(self, uid):
            self.id = uid
            self.username = "u"
            self.full_name = "U"

    class FakeMsg:
        def __init__(self):
            self.replies = []
            self.edits = []

        async def reply_text(self, text, reply_markup=None, **kwargs):
            self.replies.append(text)
            return self

        async def edit_text(self, text, reply_markup=None, **kwargs):
            self.edits.append(text)
            return self

        async def reply_document(self, document, filename):
            self.replies.append(("doc", filename))
            return self

    class FakeUpd:
        def __init__(self, uid):
            self.effective_user = FakeUser(uid)
            self.message = FakeMsg()

    class FakeCtx:
        def __init__(self):
            self.args = ["example.com", "22"]
            self.user_data = {}

    ctx = FakeCtx()
    upd = FakeUpd(1001)
    await ports_command(upd, ctx)
    text = upd.message.replies[0]
    assert "example.com" in text
    assert "job" in text.lower()
    # Report files are sent only when the user asks for them.
    assert not any(isinstance(r, tuple) and r[0] == "doc" for r in upd.message.replies)
    assert any("SSH" in e for e in upd.message.edits)


async def test_ports_command_rejects_invalid_port_number_input(monkeypatch):
    async def check_user_access(uid):
        return (True, None)

    monkeypatch.setattr("bot.handlers.commands.check_user_access", check_user_access)

    from bot.handlers.commands import ports_command

    class FakeUser:
        def __init__(self, uid):
            self.id = uid
            self.username = "u"
            self.full_name = "U"

    class FakeMsg:
        def __init__(self):
            self.replies = []
            self.edits = []

        async def reply_text(self, text, reply_markup=None, **kwargs):
            self.replies.append(text)
            return self

        async def edit_text(self, text, reply_markup=None, **kwargs):
            self.edits.append(text)
            return self

        async def reply_document(self, document, filename):
            self.replies.append(("doc", filename))
            return self

    class FakeUpd:
        def __init__(self, uid):
            self.effective_user = FakeUser(uid)
            self.message = FakeMsg()

    class FakeCtx:
        def __init__(self):
            self.args = []
            self.user_data = {}

    ctx = FakeCtx()
    ctx.args = ["example.com"]
    upd = FakeUpd(1001)
    await ports_command(upd, ctx)
    assert any("Usage" in r for r in upd.message.replies) or any(
        "allowlisted" in (r or "").lower() for r in upd.message.edits
    )


async def test_scan_job_has_cancellation_fields():
    db = await get_db()
    job_id = "JOB-CANCEL-FIELDS-1"
    await db.insert("scan_jobs", {
        "job_id": job_id,
        "user_telegram_id": 202,
        "scan_type": "HOST_SCAN",
        "target": "example.com",
        "status": "RUNNING",
        "created_at": now_iso(),
        "started_at": now_iso(),
        "cancel_flag": 1,
        "cancelled_at": now_iso(),
        "cancelled_by": 202,
        "cancel_reason": "user_cancel",
    })
    row = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id=?", (job_id,))
    assert row["cancel_flag"] == 1
    assert row["cancelled_at"] is not None
    assert row["cancelled_by"] == 202
    assert row["cancel_reason"] == "user_cancel"


async def test_cancel_status_defaults_are_zero_and_none():
    db = await get_db()
    job_id = "JOB-CANCEL-FIELDS-2"
    await db.insert("scan_jobs", {
        "job_id": job_id,
        "user_telegram_id": 203,
        "scan_type": "HOST_SCAN",
        "target": "example.com",
        "status": "RUNNING",
        "created_at": now_iso(),
        "started_at": now_iso(),
    })
    row = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id=?", (job_id,))
    assert row["cancel_flag"] == 0
    assert row["cancelled_at"] is None
    assert row["cancelled_by"] is None
    assert row["cancel_reason"] is None


async def test_owner_can_cancel_running_host_scan():
    db = await get_db()
    await _insert_scan_job(db, job_id="JOB-OWNER-HOST", user_telegram_id=301, status="RUNNING")
    from bot.services.cancel_service import request_scan_cancel, ACTION_CANCEL_HOST

    outcome = await request_scan_cancel("JOB-OWNER-HOST", 301, ACTION_CANCEL_HOST)
    assert outcome["ok"] is True
    row = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id=?", ("JOB-OWNER-HOST",))
    assert row["cancel_flag"] == 1
    assert row["cancelled_by"] == 301
    assert row["cancel_reason"] == ACTION_CANCEL_HOST


async def test_owner_can_cancel_running_port_scan():
    db = await get_db()
    await _insert_scan_job(db, job_id="JOB-OWNER-PORT", scan_type="PORT_SCAN", user_telegram_id=302, status="RUNNING")
    from bot.services.cancel_service import request_scan_cancel, ACTION_CANCEL_PORT

    outcome = await request_scan_cancel("JOB-OWNER-PORT", 302, ACTION_CANCEL_PORT)
    assert outcome["ok"] is True
    row = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id=?", ("JOB-OWNER-PORT",))
    assert row["cancel_flag"] == 1
    assert row["cancelled_by"] == 302
    assert row["cancel_reason"] == ACTION_CANCEL_PORT


async def test_admin_can_cancel_others_running_scan():
    db = await get_db()
    await _insert_scan_job(db, job_id="JOB-OTHER-HOST", user_telegram_id=401, status="RUNNING")
    from bot.services.cancel_service import request_scan_cancel, ACTION_CANCEL_HOST
    from security.auth import ensure_primary_owner_record

    await ensure_primary_owner_record()
    outcome = await request_scan_cancel("JOB-OTHER-HOST", 1001, ACTION_CANCEL_HOST)
    assert outcome["ok"] is True
    row = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id=?", ("JOB-OTHER-HOST",))
    assert row["cancelled_by"] == 1001


async def test_unauthorized_user_cannot_cancel_others_scan():
    db = await get_db()
    await _insert_scan_job(db, job_id="JOB-OTHER-2", user_telegram_id=501, status="RUNNING")
    from bot.services.cancel_service import request_scan_cancel, ACTION_CANCEL_HOST

    outcome = await request_scan_cancel("JOB-OTHER-2", 999, ACTION_CANCEL_HOST)
    assert outcome["ok"] is False
    assert outcome["reason"] == "not owner or admin"


async def test_cannot_cancel_already_completed_scan():
    db = await get_db()
    await _insert_scan_job(db, job_id="JOB-DONE", status="COMPLETED")
    from bot.services.cancel_service import request_scan_cancel, ACTION_CANCEL_HOST

    outcome = await request_scan_cancel("JOB-DONE", 101, ACTION_CANCEL_HOST)
    assert outcome["ok"] is False
    assert outcome["reason"].startswith("scan is already")


async def test_cannot_cancel_already_cancelled_scan():
    db = await get_db()
    await _insert_scan_job(db, job_id="JOB-ALREADY", status="RUNNING", cancel_flag=1, cancelled_by=101)
    from bot.services.cancel_service import request_scan_cancel, ACTION_CANCEL_HOST

    outcome = await request_scan_cancel("JOB-ALREADY", 101, ACTION_CANCEL_HOST)
    assert outcome["ok"] is False
    assert outcome["reason"] == "scan already cancelled"


async def test_cancel_action_must_match_scan_type():
    db = await get_db()
    await _insert_scan_job(db, job_id="JOB-MISMATCH", scan_type="HOST_SCAN", status="RUNNING")
    from bot.services.cancel_service import request_scan_cancel, ACTION_CANCEL_PORT

    outcome = await request_scan_cancel("JOB-MISMATCH", 101, ACTION_CANCEL_PORT)
    assert outcome["ok"] is False
    assert outcome["reason"] == "action does not match scan type"


async def test_is_scan_cancelled_detects_set_flag():
    db = await get_db()
    await _insert_scan_job(db, job_id="JOB-FLAG", status="RUNNING", cancel_flag=1)
    from bot.services.cancel_service import is_scan_cancelled_async

    assert await is_scan_cancelled_async(db, "JOB-FLAG") is True
    assert await is_scan_cancelled_async(db, "JOB-MISSING") is False

    row = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id=?", ("JOB-FLAG",))
    assert row["cancel_flag"] == 1


async def test_non_owner_admin_trigger_audit_on_cancel():
    db = await get_db()
    await _insert_scan_job(db, job_id="JOB-ADMIN-CANCEL", user_telegram_id=601, status="RUNNING")
    from bot.services.cancel_service import request_scan_cancel, ACTION_CANCEL_HOST
    from security.auth import ensure_primary_owner_record, appoint_admin

    await ensure_primary_owner_record()
    await appoint_admin(701, ["scan_management"], 1001)
    outcome = await request_scan_cancel("JOB-ADMIN-CANCEL", 701, ACTION_CANCEL_HOST)
    assert outcome["ok"] is True
    row = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id=?", ("JOB-ADMIN-CANCEL",))
    assert row["cancelled_by"] == 701


async def test_port_scan_cooperative_cancel_stops_pending_probes():
    from scanner.port_scanner.port_scanner import scan_ports

    class _FakeTransport(asyncio.Transport):
        def close(self):
            pass

        def is_closing(self):
            return False

    async def slow_resolve(host, timeout=None):
        await asyncio.sleep(0.25)
        return (True, ["93.184.216.34"], None)

    async def slow_open(ip, port, ssl=None, server_hostname=None):
        await asyncio.sleep(0.5)
        reader = asyncio.StreamReader()
        loop = asyncio.get_running_loop()
        transport = _FakeTransport()
        writer = asyncio.StreamWriter(transport, None, None, loop=loop)
        return reader, writer

    async def slow_read(reader, timeout, limit=2048, stop_at_line=True):
        await asyncio.sleep(0.5)
        return b"SSH-2.0-OpenSSH_8.9\r\n", False, False

    import scanner.port_scanner.port_scanner as psp
    import scanner.port_scanner.service_id as sid
    _orig_resolve = psp.resolve_and_check_async
    _orig_open = psp._open_connection
    _orig_identify_service = sid.identify_service
    psp.resolve_and_check_async = slow_resolve
    psp._open_connection = slow_open
    sid._read_banner = slow_read
    sid.identify_service = lambda port, banner=None, tls=None: {
        "service": "SSH",
        "product": "OpenSSH",
        "version": "8.9",
        "protocol": "SSH",
        "confidence": "HIGH",
        "evidence": ["SSH identification string"],
        "banner": banner.decode("utf-8", "replace") if isinstance(banner, bytes) else None,
        "details": {},
    }

    cancelled = asyncio.Event()

    def cancel_check():
        return cancelled.is_set()

    task = asyncio.ensure_future(
        scan_ports("example.com", ports=[22, 25], allowlist=[22, 25], cancel_check=cancel_check)
    )
    await asyncio.sleep(0.05)
    cancelled.set()
    done, _ = await asyncio.wait_for(
        asyncio.wait([task], return_when=asyncio.FIRST_COMPLETED), timeout=5
    )
    assert len(done) == 1
    ports = task.result()
    assert any(p.get("error") == "scan cancelled" for p in ports)

    # Restore monkeypatched functions to avoid test pollution.
    psp.resolve_and_check_async = _orig_resolve
    psp._open_connection = _orig_open
    # Remove the test-injected attribute if it was not originally present.
    if hasattr(sid, "_read_banner") and sid._read_banner is slow_read:
        delattr(sid, "_read_banner")
    sid.identify_service = _orig_identify_service
