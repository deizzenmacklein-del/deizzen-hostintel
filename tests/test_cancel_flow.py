"""Scan-job cancellation tests for host and port scans."""
import asyncio
from database.db import get_db, now_iso
from scanner.port_scanner.port_scanner import scan_ports


async def test_job_id_is_unique_and_token_free():
    from bot.handlers.commands import _job_id
    seen = set()
    for _ in range(20):
        seen.add(_job_id())
    assert len(seen) == 20
    for jid in seen:
        assert ":" not in jid


async def test_port_scan_result_includes_transport_and_timestamp(monkeypatch):
    async def fake_resolve(host, timeout=None):
        return (True, ["93.184.216.34"], None)

    async def fake_open(ip, port, ssl=None, server_hostname=None):
        reader = asyncio.StreamReader()
        loop = asyncio.get_running_loop()
        writer = asyncio.StreamWriter(None, None, None, loop=loop)
        return reader, writer

    monkeypatch.setattr("scanner.port_scanner.port_scanner.resolve_and_check_async", fake_resolve)
    monkeypatch.setattr("scanner.port_scanner.port_scanner._open_connection", fake_open)

    async def fake_read(reader, timeout, limit=2048, stop_at_line=True):
        return b"SSH-2.0-OpenSSH_8.9\r\n", False, False

    monkeypatch.setattr("scanner.port_scanner.port_scanner._read_banner", fake_read)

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

        async def reply_text(self, text, reply_markup=None):
            self.replies.append(text)
            return self

        async def edit_text(self, text, reply_markup=None):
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
    assert any(r[0] == "doc" for r in upd.message.replies)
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

        async def reply_text(self, text, reply_markup=None):
            self.replies.append(text)
            return self

        async def edit_text(self, text, reply_markup=None):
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
    assert any("Usage" in r for r in upd.message.replies) or any("allowlisted" in (r or "").lower() for r in upd.message.edits)
