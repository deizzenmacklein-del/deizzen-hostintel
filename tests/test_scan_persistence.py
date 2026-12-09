"""Persistent scan recovery for interactive navigation."""
import json
import uuid

from bot.scan_cache import clear_cache, load_scan, get_scan
from database.db import get_db, now_iso


async def test_scan_reloads_from_database():
    clear_cache()
    job_id = "JOB-" + uuid.uuid4().hex[:12]
    scan = {"host": "example.com", "status": "SUCCESS", "http": {"https_status": 200}}
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": job_id,
        "user_telegram_id": 4242,
        "scan_type": "HOST_SCAN",
        "target": "example.com",
        "status": "COMPLETED",
        "created_at": now_iso(),
        "result_json": json.dumps(scan),
        "result_summary": "summary text",
    })
    assert get_scan(job_id) is None
    loaded = await load_scan(job_id)
    assert loaded is not None
    assert loaded["result"]["host"] == "example.com"
    assert loaded["user_id"] == 4242
    assert loaded["kind"] == "HOST_SCAN"
    assert get_scan(job_id) is not None


async def test_missing_scan_returns_none():
    clear_cache()
    assert await load_scan("JOB-DOES-NOT-EXIST") is None


async def test_scan_without_result_json_returns_none():
    clear_cache()
    job_id = "JOB-" + uuid.uuid4().hex[:12]
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": job_id,
        "user_telegram_id": 4242,
        "scan_type": "HOST_SCAN",
        "target": "example.com",
        "status": "FAILED",
        "created_at": now_iso(),
    })
    assert await load_scan(job_id) is None


async def test_recovered_scan_keeps_owner_boundary():
    clear_cache()
    job_id = "JOB-" + uuid.uuid4().hex[:12]
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": job_id,
        "user_telegram_id": 777,
        "scan_type": "SNI_SCAN",
        "target": "example.com",
        "status": "COMPLETED",
        "created_at": now_iso(),
        "result_json": json.dumps({"hostname": "example.com", "status": "SUCCESS"}),
    })
    loaded = await load_scan(job_id)
    assert loaded["user_id"] == 777
    assert loaded["user_id"] != 778
    assert loaded["kind"] == "SNI_SCAN"
