"""Guard rules for scan cancellation."""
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
