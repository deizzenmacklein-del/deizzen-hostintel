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
