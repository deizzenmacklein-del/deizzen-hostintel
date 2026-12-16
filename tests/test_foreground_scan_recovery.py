"""Foreground scan registration, cancellation and orphan recovery."""
import json

import pytest

from database.db import get_db, now_iso
from workers.foreground_jobs import (
    active_foreground_jobs, register_foreground_job, track_foreground_job,
    unregister_foreground_job,
)
from workers.scheduler import (
    recover_interrupted_scans, recover_stale_foreground_scans,
)

OLD = "2020-01-01T00:00:00+00:00"


class FakeUser:
    def __init__(self, uid=1001):
        self.id = uid
        self.username = "owner"


class FakeMessage:
    def __init__(self):
        self.message_id = 1
        self.replies = []
        self.edits = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        return self

    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_text(self, text=None, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self


class FakeUpdate:
    def __init__(self):
        self.effective_user = FakeUser(1001)
        self.effective_message = FakeMessage()
        self.message = self.effective_message


async def _insert_scan(db, job_id, status="RUNNING", **extra):
    data = {
        "job_id": job_id, "user_telegram_id": 1001, "scan_type": "HOST_SCAN",
        "target": "example.com", "status": status, "mode": "auto",
        "created_at": OLD, "started_at": OLD, "worker_id": None,
    }
    data.update(extra)
    await db.insert("scan_jobs", data)


def _patch_success_flow(monkeypatch, scan_run, fake_scan):
    monkeypatch.setattr(scan_run, "scan_host", fake_scan)
    monkeypatch.setattr(scan_run, "format_host_report", lambda scan: "Host report")
    monkeypatch.setattr(scan_run, "scan_completion_summary", lambda scan: "Complete")
    monkeypatch.setattr(scan_run, "exec_summary", lambda scan: "Summary")
    monkeypatch.setattr(scan_run, "host_state_line", lambda scan: "LIVE")
    monkeypatch.setattr(scan_run, "render_pages", lambda text: [text])
    monkeypatch.setattr(scan_run, "store_scan", lambda *args, **kwargs: None)

    async def fake_update_from_scan(*args, **kwargs):
        return None, False, "not registered"

    async def fake_notify(*args, **kwargs):
        return None

    monkeypatch.setattr(scan_run, "update_from_scan", fake_update_from_scan)
    monkeypatch.setattr(scan_run, "_notify_scan", fake_notify)


@pytest.mark.asyncio
async def test_foreground_scan_completes_normally_and_unregisters(monkeypatch):
    from bot.handlers import scan_run

    async def fake_scan(target, mode="auto", options=None, job_id=None, progress=None):
        assert job_id in active_foreground_jobs()
        return {
            "status": "SUCCESS", "job_id": job_id, "host": target,
            "target": target, "dns": {}, "http": {},
        }

    _patch_success_flow(monkeypatch, scan_run, fake_scan)
    update = FakeUpdate()
    result = await scan_run.run_single_scan(
        update, type("Ctx", (), {"user_data": {}})(), "example.com", "auto", [],
        job_id="FG-NORMAL",
    )
    assert result["status"] == "SUCCESS"
    assert "FG-NORMAL" not in active_foreground_jobs()
    db = await get_db()
    row = await db.fetchone("SELECT status FROM scan_jobs WHERE job_id='FG-NORMAL'")
    assert row["status"] == "COMPLETED"
    assert await recover_stale_foreground_scans() == []
    row = await db.fetchone("SELECT status FROM scan_jobs WHERE job_id='FG-NORMAL'")
    assert row["status"] == "COMPLETED"


@pytest.mark.asyncio
async def test_foreground_scan_explicit_cancel_stays_cancelled(monkeypatch):
    from bot.handlers import scan_run

    async def fake_scan(target, mode="auto", options=None, job_id=None, progress=None):
        await (await get_db()).update(
            "scan_jobs", {"cancel_flag": 1, "cancelled_by": 1001}, "job_id=?", (job_id,),
        )
        return {"status": "CANCELLED", "job_id": job_id, "host": target, "target": target}

    _patch_success_flow(monkeypatch, scan_run, fake_scan)
    update = FakeUpdate()
    result = await scan_run.run_single_scan(
        update, type("Ctx", (), {"user_data": {}})(), "example.com", "auto", [],
        job_id="FG-CANCEL",
    )
    assert result["status"] == "CANCELLED"
    assert "FG-CANCEL" not in active_foreground_jobs()
    db = await get_db()
    row = await db.fetchone("SELECT status FROM scan_jobs WHERE job_id='FG-CANCEL'")
    assert row["status"] == "CANCELLED"
    await recover_stale_foreground_scans(grace_seconds=0)
    row = await db.fetchone("SELECT status FROM scan_jobs WHERE job_id='FG-CANCEL'")
    assert row["status"] == "CANCELLED"


@pytest.mark.asyncio
async def test_lost_foreground_scan_becomes_interrupted_not_completed():
    db = await get_db()
    await _insert_scan(db, "FG-LOST")
    recovered = await recover_stale_foreground_scans(grace_seconds=30)
    assert recovered == [("FG-LOST", "INTERRUPTED")]
    row = await db.fetchone(
        "SELECT status, finished_at, error FROM scan_jobs WHERE job_id='FG-LOST'"
    )
    assert row["status"] == "INTERRUPTED"
    assert row["finished_at"]
    assert "no longer active" in row["error"]
    assert "partial results kept" in row["error"]


@pytest.mark.asyncio
async def test_interrupted_foreground_scan_preserves_partial_results():
    db = await get_db()
    partial = {"stage": "http", "dns": {"A": {"values": ["203.0.113.5"]}}}
    await _insert_scan(db, "FG-PARTIAL", result_json=json.dumps(partial))
    recovered = await recover_stale_foreground_scans(grace_seconds=0)
    assert recovered == [("FG-PARTIAL", "INTERRUPTED")]
    row = await db.fetchone(
        "SELECT status, result_json FROM scan_jobs WHERE job_id='FG-PARTIAL'"
    )
    assert row["status"] == "INTERRUPTED"
    assert json.loads(row["result_json"]) == partial


@pytest.mark.asyncio
async def test_active_foreground_scan_is_never_interrupted():
    db = await get_db()
    await _insert_scan(db, "FG-ACTIVE")
    register_foreground_job("FG-ACTIVE")
    try:
        assert await recover_stale_foreground_scans(grace_seconds=0) == []
        row = await db.fetchone("SELECT status FROM scan_jobs WHERE job_id='FG-ACTIVE'")
        assert row["status"] == "RUNNING"
    finally:
        unregister_foreground_job("FG-ACTIVE")
    recovered = await recover_stale_foreground_scans(grace_seconds=0)
    assert recovered == [("FG-ACTIVE", "INTERRUPTED")]
    row = await db.fetchone("SELECT status FROM scan_jobs WHERE job_id='FG-ACTIVE'")
    assert row["status"] == "INTERRUPTED"


@pytest.mark.asyncio
async def test_repeated_foreground_recovery_is_idempotent():
    db = await get_db()
    await _insert_scan(db, "FG-ONCE", result_json='{"keep": true}')
    notifications_before = await db.fetchall("SELECT * FROM notifications")
    first = await recover_stale_foreground_scans(grace_seconds=0)
    second = await recover_stale_foreground_scans(grace_seconds=0)
    assert first == [("FG-ONCE", "INTERRUPTED")]
    assert second == []
    rows = await db.fetchall("SELECT * FROM scan_jobs WHERE job_id='FG-ONCE'")
    assert len(rows) == 1
    assert rows[0]["status"] == "INTERRUPTED"
    assert json.loads(rows[0]["result_json"]) == {"keep": True}
    notifications_after = await db.fetchall("SELECT * FROM notifications")
    assert len(notifications_after) == len(notifications_before)


@pytest.mark.asyncio
async def test_restart_recovery_respects_cancellation_and_is_idempotent():
    db = await get_db()
    await db.insert("lockdown_state", {"id": 1, "active": 0})
    partial = {"partial": True}
    await _insert_scan(db, "FG-RESTART-RUN", result_json=json.dumps(partial))
    await _insert_scan(db, "FG-RESTART-CANCEL", cancel_flag=1)
    await _insert_scan(db, "FG-RESTART-PENDING", status="PENDING")
    await _insert_scan(db, "FG-RESTART-DONE", status="COMPLETED")

    counts = await recover_interrupted_scans()
    assert counts["scans"] == 2
    assert counts["cancelled"] == 1
    rows = {
        row["job_id"]: row
        for row in await db.fetchall("SELECT * FROM scan_jobs")
    }
    assert rows["FG-RESTART-RUN"]["status"] == "INTERRUPTED"
    assert json.loads(rows["FG-RESTART-RUN"]["result_json"]) == partial
    assert rows["FG-RESTART-CANCEL"]["status"] == "CANCELLED"
    assert rows["FG-RESTART-PENDING"]["status"] == "INTERRUPTED"
    assert rows["FG-RESTART-DONE"]["status"] == "COMPLETED"

    again = await recover_interrupted_scans()
    assert again["scans"] == 0
    assert again["cancelled"] == 0
    still = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id='FG-RESTART-RUN'")
    assert still["status"] == "INTERRUPTED"
    assert json.loads(still["result_json"]) == partial
    still_cancel = await db.fetchone(
        "SELECT status FROM scan_jobs WHERE job_id='FG-RESTART-CANCEL'"
    )
    assert still_cancel["status"] == "CANCELLED"


@pytest.mark.asyncio
async def test_track_foreground_job_context_unregisters():
    assert "FG-CONTEXT" not in active_foreground_jobs()
    with track_foreground_job("FG-CONTEXT"):
        assert "FG-CONTEXT" in active_foreground_jobs()
    assert "FG-CONTEXT" not in active_foreground_jobs()
    # A fresh orphan inside the grace period is not stale yet.
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": "FG-FRESH", "user_telegram_id": 1001, "scan_type": "HOST_SCAN",
        "target": "example.com", "status": "RUNNING", "created_at": now_iso(),
        "started_at": now_iso(), "worker_id": None,
    })
    assert await recover_stale_foreground_scans(grace_seconds=30) == []
    row = await db.fetchone("SELECT status FROM scan_jobs WHERE job_id='FG-FRESH'")
    assert row["status"] == "RUNNING"


@pytest.mark.asyncio
async def test_queued_background_scan_is_not_treated_as_orphaned_foreground():
    db = await get_db()
    await _insert_scan(db, "FG-BG-QUEUED", status="PENDING")
    await db.insert("background_jobs", {
        "job_id": "BG-QUEUED-1", "owner_telegram_id": 1001,
        "job_type": "scan_retry", "target": "example.com",
        "payload": json.dumps({"scan_job_id": "FG-BG-QUEUED"}),
        "status": "PENDING", "priority": 5, "attempts": 0, "max_attempts": 3,
        "created_at": OLD,
    })
    assert await recover_stale_foreground_scans(grace_seconds=0) == []
    row = await db.fetchone("SELECT status FROM scan_jobs WHERE job_id='FG-BG-QUEUED'")
    assert row["status"] == "PENDING"


@pytest.mark.asyncio
async def test_admin_stale_recovery_skips_active_foreground_scan():
    from bot.handlers import system_admin

    db = await get_db()
    await _insert_scan(db, "FG-ADMIN-ACTIVE")
    await _insert_scan(db, "FG-ADMIN-ORPHAN")
    register_foreground_job("FG-ADMIN-ACTIVE")
    try:
        q = FakeUpdate().effective_message
        await system_admin.maintenance_stale_confirm(q, 1001)
    finally:
        unregister_foreground_job("FG-ADMIN-ACTIVE")
    active = await db.fetchone(
        "SELECT status FROM scan_jobs WHERE job_id='FG-ADMIN-ACTIVE'"
    )
    orphan = await db.fetchone(
        "SELECT status FROM scan_jobs WHERE job_id='FG-ADMIN-ORPHAN'"
    )
    assert active["status"] == "RUNNING"
    assert orphan["status"] == "INTERRUPTED"
