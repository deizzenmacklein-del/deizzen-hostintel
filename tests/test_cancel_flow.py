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
