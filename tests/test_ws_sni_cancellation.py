"""WebSocket and SNI scans honor cancellation before, during and near completion."""
import asyncio
import json

import pytest

from database.db import get_db, now_iso
from workers.foreground_jobs import active_foreground_jobs


class FakeUser:
    def __init__(self, uid=1001):
        self.id = uid
        self.username = "owner"


class FakeMessage:
    def __init__(self, on_reply=None):
        self.message_id = 1
        self.replies = []
        self.edits = []
        self.on_reply = on_reply

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        if self.on_reply:
            await self.on_reply()
        return self

    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_text(self, text=None, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self


class FakeUpdate:
    def __init__(self, on_reply=None):
        self.effective_user = FakeUser(1001)
        self.effective_message = FakeMessage(on_reply=on_reply)
        self.message = self.effective_message


class FakeContext:
    def __init__(self, args):
        self.args = args


def _ws_result(marker="result"):
    return {
        "endpoint": "wss://example.com/ws", "scheme": "wss",
        "host": "example.com", "port": 443, "path": "/ws",
        "timestamp": now_iso(), "dns_ok": True, "tcp_ok": True,
        "tls_ok": True, "tls_verified": True, "upgrade_ok": True,
        "handshake_ok": True, "status_code": 101, "headers": {},
        "latency_ms": 1, "error": None, "status": "OK", "marker": marker,
    }


def _sni_result(marker="result"):
    return {
        "hostname": "example.com", "dest_ip": "93.184.216.34",
        "port": 443, "timestamp": now_iso(), "errors": [],
        "status": "OK", "resolved_ips": ["93.184.216.34"],
        "dest_ip": "93.184.216.34", "marker": marker,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("workflow", ["ws", "sni"])
@pytest.mark.parametrize("scenario", ["before", "during", "near"])
async def test_ws_and_sni_cancellation_scenarios(monkeypatch, workflow, scenario):
    from bot.handlers import scan_ops, ws_ops
    import diagnostics.executor as diag_executor
    import notifications.centre as notify_centre

    db = await get_db()
    from security.auth import create_user, set_user_state
    await create_user(1001, username="owner", display_name="Owner")
    await set_user_state(1001, "APPROVED", actor_id=1001, reason="test")
    job_id = "JOB-%s-%s" % (workflow.upper(), scenario.upper())
    notifications = []
    stored = []

    async def fake_notify(user_id, jid, scan_type, target, status):
        notifications.append((jid, scan_type, status))

    monkeypatch.setattr(notify_centre, "notify_scan_lifecycle", fake_notify)
    monkeypatch.setattr(ws_ops, "store_scan", lambda *a, **k: stored.append("ws"))
    monkeypatch.setattr(scan_ops, "store_scan", lambda *a, **k: stored.append("sni"))
    monkeypatch.setattr(ws_ops, "format_ws_report", lambda result: "ws report")
    monkeypatch.setattr(scan_ops, "format_sni_report", lambda result: "sni report")

    async def mark_cancelled():
        await db.update("scan_jobs", {"cancel_flag": 1}, "job_id=?", (job_id,))

    if scenario == "before":
        update = FakeUpdate(on_reply=mark_cancelled)
    else:
        update = FakeUpdate()

    if workflow == "ws":
        monkeypatch.setattr(ws_ops, "_job_id", lambda: job_id)

        async def fake_ws(endpoint):
            await mark_cancelled()
            if scenario == "during":
                await asyncio.sleep(2)
            return _ws_result("near" if scenario == "near" else "during")

        monkeypatch.setattr(ws_ops, "test_websocket", fake_ws)
        await ws_ops.ws_run(update, None, "wss://example.com/ws")
        scan_type = "WS_TEST"
    else:
        monkeypatch.setattr(scan_ops, "_job_id", lambda: job_id)

        async def fake_run_diagnostic(*args, **kwargs):
            await mark_cancelled()
            if scenario == "during":
                await asyncio.sleep(2)
            return _sni_result("near" if scenario == "near" else "during")

        monkeypatch.setattr(diag_executor, "run_diagnostic", fake_run_diagnostic)
        await scan_ops.sni_command(update, FakeContext(["example.com"]))
        scan_type = "SNI_SCAN"

    row = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id=?", (job_id,))
    assert row["status"] == "CANCELLED"
    assert row["status"] != "COMPLETED"
    assert row["finished_at"]
    assert job_id not in active_foreground_jobs()
    assert notifications == [(job_id, scan_type, "CANCELLED")]
    assert stored == []
    if scenario == "near":
        assert json.loads(row["result_json"])["marker"] == "near"
    assert update.message.edits
