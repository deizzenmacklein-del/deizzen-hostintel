"""Stale worker detection keeps active jobs and recovers abandoned work safely."""
import json
import time

import pytest

from database.db import get_db, now_iso
from workers.scheduler import (
    recover_background_jobs_on_start,
    recover_stale_background_jobs,
)


async def _job(db, job_id, status, *, started_at=None, cancel_requested=0,
               payload=None):
    now = now_iso()
    await db.insert("background_jobs", {
        "job_id": job_id, "owner_telegram_id": 1001, "job_type": "scan_retry",
        "target": "example.com", "payload": json.dumps(payload or {}),
        "status": status, "priority": 5, "attempts": 1, "max_attempts": 3,
        "cancel_requested": cancel_requested, "created_at": now,
        "started_at": started_at or now,
    })


@pytest.mark.asyncio
async def test_stale_detection_distinguishes_active_stale_and_finished_jobs():
    db = await get_db()
    old = "2020-01-01T00:00:00+00:00"
    # 1. A normal completed job is untouched.
    await _job(db, "JOB-DONE", "COMPLETED", started_at=old)
    # 2. A cancelled job is untouched.
    await _job(db, "JOB-CANCEL", "CANCELLED", started_at=old)
    # 3. A healthy long-running job still owned by this worker is untouched.
    await _job(db, "JOB-ACTIVE", "RUNNING", started_at=old)
    # 4. A running job with no live task becomes INTERRUPTED, and its linked
    #    scan job keeps its partial stored result.
    await _job(db, "JOB-STALE", "RUNNING", started_at=old,
               payload={"scan_job_id": "SCAN-STALE", "worker_id": "WRK-dead"})
    await db.insert("scan_jobs", {
        "job_id": "SCAN-STALE", "user_telegram_id": 1001,
        "scan_type": "HOST_SCAN", "target": "example.com",
        "status": "RUNNING", "created_at": old, "started_at": old,
        "worker_id": "WRK-dead", "result_json": json.dumps({"partial": True}),
    })
    # 5. A cancelled job whose worker vanished is closed as CANCELLED.
    await _job(db, "JOB-STALE-CANCEL", "RUNNING", started_at=old,
               cancel_requested=1)
    # 6. A just-started job inside the grace period is not stale.
    await _job(db, "JOB-FRESH", "RUNNING", started_at=now_iso())

    started = time.monotonic()
    recovered = await recover_stale_background_jobs(
        active_job_ids=["JOB-ACTIVE"], grace_seconds=30,
    )
    elapsed = time.monotonic() - started
    by_id = dict(recovered)
    assert by_id == {
        "JOB-STALE": "INTERRUPTED",
        "JOB-STALE-CANCEL": "CANCELLED",
    }
    assert elapsed < 2.0  # measured recovery is bounded and quick

    statuses = {
        row["job_id"]: row["status"]
        for row in await db.fetchall("SELECT job_id, status FROM background_jobs")
    }
    assert statuses["JOB-DONE"] == "COMPLETED"
    assert statuses["JOB-CANCEL"] == "CANCELLED"
    assert statuses["JOB-ACTIVE"] == "RUNNING"
    assert statuses["JOB-FRESH"] == "RUNNING"
    assert statuses["JOB-STALE"] == "INTERRUPTED"
    assert statuses["JOB-STALE-CANCEL"] == "CANCELLED"

    stale = await db.fetchone(
        "SELECT status, error, finished_at FROM background_jobs WHERE job_id='JOB-STALE'"
    )
    assert stale["status"] == "INTERRUPTED"
    assert "not completed" in stale["error"]
    assert stale["finished_at"]

    scan = await db.fetchone(
        "SELECT status, error, result_json, finished_at FROM scan_jobs "
        "WHERE job_id='SCAN-STALE'"
    )
    assert scan["status"] == "INTERRUPTED"
    assert "partial results kept" in scan["error"]
    assert json.loads(scan["result_json"]) == {"partial": True}
    assert scan["finished_at"]

    # A second pass is idempotent and cannot execute or overwrite finished work.
    again = await recover_stale_background_jobs(
        active_job_ids=["JOB-ACTIVE"], grace_seconds=30,
    )
    assert again == []
    still = await db.fetchone(
        "SELECT status, result_json FROM scan_jobs WHERE job_id='SCAN-STALE'"
    )
    assert still["status"] == "INTERRUPTED"
    assert json.loads(still["result_json"]) == {"partial": True}


@pytest.mark.asyncio
async def test_restart_recovery_never_resumes_a_cancelled_job():
    db = await get_db()
    await db.insert("lockdown_state", {"id": 1, "active": 0})
    await _job(db, "JOB-RUN-CANCELLED", "RUNNING", cancel_requested=1)
    await _job(db, "JOB-RUN-NORMAL", "RUNNING")
    await _job(db, "JOB-PAUSED", "PAUSED")
    await _job(db, "JOB-COMPLETE", "COMPLETED")

    counts = await recover_background_jobs_on_start()
    assert counts["cancelled"] == 1
    assert counts["resumed"] == 1
    assert counts["paused"] == 1
    rows = {
        row["job_id"]: row
        for row in await db.fetchall("SELECT * FROM background_jobs")
    }
    assert rows["JOB-RUN-CANCELLED"]["status"] == "CANCELLED"
    assert rows["JOB-RUN-CANCELLED"]["finished_at"]
    assert rows["JOB-RUN-NORMAL"]["status"] == "PENDING"
    assert rows["JOB-RUN-NORMAL"]["started_at"] is None
    assert rows["JOB-PAUSED"]["status"] == "PENDING"
    assert rows["JOB-COMPLETE"]["status"] == "COMPLETED"


@pytest.mark.asyncio
async def test_stale_cancelled_background_job_closes_linked_scan_as_cancelled():
    db = await get_db()
    old = "2020-01-01T00:00:00+00:00"
    await _job(db, "JOB-CANCEL-LINKED", "RUNNING", started_at=old,
               cancel_requested=1,
               payload={"scan_job_id": "SCAN-CANCEL-LINKED", "worker_id": "WRK-dead"})
    await db.insert("scan_jobs", {
        "job_id": "SCAN-CANCEL-LINKED", "user_telegram_id": 1001,
        "scan_type": "HOST_SCAN", "target": "example.com",
        "status": "RUNNING", "created_at": old, "started_at": old,
        "worker_id": "WRK-dead", "result_json": json.dumps({"partial": True}),
    })
    recovered = await recover_stale_background_jobs(grace_seconds=30)
    assert recovered == [("JOB-CANCEL-LINKED", "CANCELLED")]
    scan = await db.fetchone(
        "SELECT status, error, result_json FROM scan_jobs WHERE job_id='SCAN-CANCEL-LINKED'"
    )
    assert scan["status"] == "CANCELLED"
    assert "partial results kept" in scan["error"]
    assert json.loads(scan["result_json"]) == {"partial": True}
