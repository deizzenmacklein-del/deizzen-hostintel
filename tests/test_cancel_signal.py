"""Cancellation signal and audit tests."""
import asyncio
from database.db import get_db, now_iso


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
