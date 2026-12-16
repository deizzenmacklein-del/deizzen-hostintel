"""Regression tests for queued scan retry recovery and cancellation handling."""
import json

import pytest

from database.db import get_db, now_iso
from workers import scan_retry
from workers.scan_retry import (
    ScanRetryNotExecuted, enqueue_scan_retry, execute_scan_retry,
)
from workers.scheduler import (
    Scheduler, recover_background_jobs_on_start, recover_interrupted_scans,
    recover_stale_background_jobs,
)

OLD = "2020-01-01T00:00:00+00:00"


def _host_result(job_id, host="example.com"):
    return {
        "job_id": job_id, "host": host, "target": host,
        "status": "SUCCESS", "timestamp": now_iso(), "data_class": "LIVE RESULT",
        "dns": {"A": {"values": ["93.184.216.34"], "status": "OK"},
                "AAAA": {"values": [], "status": "OK"},
                "MX": {"values": [], "status": "OK"},
                "NS": {"values": ["ns1.example.com"], "status": "OK"}},
        "http": {"http_status": 200, "https_status": 200,
                 "final_url": "https://%s/" % host, "scheme": "https"},
        "ip": "93.184.216.34", "ip_intel": {"country": "US", "isp": "Example"},
        "server_tech": {"technologies": ["nginx"]},
        "cdn": {"provider": None}, "errors": [],
        "tls_version": "TLSv1.3", "certificate_status": "CERTIFICATE VALID",
        "cert_issuer": "Example CA", "cert_subject": "CN=%s" % host,
        "cert_not_after": "2027-01-01T00:00:00+00:00",
    }


async def _failed_original(db, job_id="SCAN-ORIG"):
    await db.insert("scan_jobs", {
        "job_id": job_id, "user_telegram_id": 1001,
        "scan_type": "HOST_SCAN", "target": "example.com",
        "status": "FAILED", "mode": "auto", "created_at": OLD,
        "started_at": OLD, "finished_at": OLD, "result_json": "{}",
    })


async def _real_retry(db, job_id="SCAN-ORIG"):
    await _failed_original(db, job_id)
    queued, error = await enqueue_scan_retry(job_id, 1001)
    assert error is None and queued and not queued["existing"]
    bg = await db.fetchone(
        "SELECT * FROM background_jobs WHERE job_id=?",
        (queued["background_job_id"],),
    )
    scan = await db.fetchone(
        "SELECT * FROM scan_jobs WHERE job_id=?", (queued["job_id"],),
    )
    return queued, bg, scan


async def _insert_scan(db, job_id, status="RUNNING", **extra):
    data = {
        "job_id": job_id, "user_telegram_id": 1001,
        "scan_type": "HOST_SCAN", "target": "example.com",
        "status": status, "mode": "auto", "created_at": OLD,
        "started_at": OLD, "worker_id": None,
    }
    data.update(extra)
    await db.insert("scan_jobs", data)


async def _insert_job(db, job_id, status, *, cancel_requested=0, payload=None):
    await db.insert("background_jobs", {
        "job_id": job_id, "owner_telegram_id": 1001,
        "job_type": "scan_retry", "target": "example.com",
        "payload": json.dumps(payload or {}), "status": status,
        "priority": 5, "attempts": 1, "max_attempts": 3,
        "cancel_requested": cancel_requested, "created_at": now_iso(),
        "started_at": now_iso(),
    })


@pytest.mark.asyncio
async def test_pending_retry_survives_startup_recovery_and_is_idempotent():
    db = await get_db()
    await db.insert("lockdown_state", {"id": 1, "active": 0})
    queued, bg, scan = await _real_retry(db)
    assert bg["status"] == "PENDING"
    assert scan["status"] == "PENDING"
    assert "worker_id" not in json.loads(bg["payload"])

    counts = await recover_background_jobs_on_start()
    scans = await recover_interrupted_scans()
    assert counts["cancelled"] == 0
    assert scans["scans"] == 0 and scans["cancelled"] == 0
    after_bg = await db.fetchone(
        "SELECT * FROM background_jobs WHERE job_id=?", (bg["job_id"],),
    )
    after_scan = await db.fetchone(
        "SELECT * FROM scan_jobs WHERE job_id=?", (queued["job_id"],),
    )
    assert after_bg["status"] == "PENDING"
    assert after_scan["status"] == "PENDING"
    assert after_scan["retry_of"] == "SCAN-ORIG"

    # Repeated startup recovery stays idempotent and cannot create duplicates.
    assert (await recover_background_jobs_on_start())["cancelled"] == 0
    assert (await recover_interrupted_scans())["scans"] == 0
    count = await db.fetchone(
        "SELECT COUNT(*) c FROM scan_jobs WHERE retry_of='SCAN-ORIG'",
    )
    assert int(count["c"]) == 1


@pytest.mark.asyncio
async def test_running_retry_is_requeued_and_executes_successfully(monkeypatch):
    db = await get_db()
    await db.insert("lockdown_state", {"id": 1, "active": 0})
    queued, bg, _scan = await _real_retry(db)
    await db.update("background_jobs", {
        "status": "RUNNING", "started_at": OLD,
    }, "job_id=?", (bg["job_id"],))
    await db.update("scan_jobs", {
        "status": "RUNNING", "started_at": OLD, "worker_id": "WRK-prior",
        "result_json": json.dumps({"partial": True}),
    }, "job_id=?", (queued["job_id"],))

    await recover_background_jobs_on_start()
    await recover_interrupted_scans()
    after_bg = await db.fetchone(
        "SELECT * FROM background_jobs WHERE job_id=?", (bg["job_id"],),
    )
    after_scan = await db.fetchone(
        "SELECT * FROM scan_jobs WHERE job_id=?", (queued["job_id"],),
    )
    assert after_bg["status"] == "PENDING"
    assert after_bg["started_at"] is None
    assert after_scan["status"] == "PENDING"
    assert after_scan["started_at"] is None and after_scan["finished_at"] is None
    assert after_scan["worker_id"] == "WRK-prior"
    assert json.loads(after_scan["result_json"]) == {"partial": True}

    async def fake_scan_host(target=None, mode="auto", options=None, job_id=None, **kwargs):
        return _host_result(job_id, target or "example.com")

    monkeypatch.setattr("scanner.host_scanner.host_scanner.scan_host", fake_scan_host)
    sched = Scheduler(bot=None)
    await sched._run_one_job(bg["job_id"])
    final_bg = await db.fetchone(
        "SELECT * FROM background_jobs WHERE job_id=?", (bg["job_id"],),
    )
    final_scan = await db.fetchone(
        "SELECT * FROM scan_jobs WHERE job_id=?", (queued["job_id"],),
    )
    assert final_bg["status"] == "COMPLETED"
    assert final_scan["status"] == "COMPLETED"
    assert final_scan["worker_id"] == sched.worker_id
    assert json.loads(final_scan["result_json"])["host"] == "example.com"
    count = await db.fetchone(
        "SELECT COUNT(*) c FROM scan_jobs WHERE retry_of='SCAN-ORIG'",
    )
    assert int(count["c"]) == 1


@pytest.mark.asyncio
async def test_retry_that_genuinely_fails_is_not_marked_completed(monkeypatch):
    db = await get_db()
    queued, bg, _scan = await _real_retry(db)

    async def failing_scan_host(target=None, mode="auto", options=None, job_id=None, **kwargs):
        raise RuntimeError("scanner exploded")

    monkeypatch.setattr("scanner.host_scanner.host_scanner.scan_host", failing_scan_host)
    sched = Scheduler(bot=None)
    await sched._run_one_job(bg["job_id"])
    final_bg = await db.fetchone(
        "SELECT * FROM background_jobs WHERE job_id=?", (bg["job_id"],),
    )
    final_scan = await db.fetchone(
        "SELECT * FROM scan_jobs WHERE job_id=?", (queued["job_id"],),
    )
    assert final_scan["status"] == "FAILED"
    assert final_bg["status"] == "FAILED"
    assert final_bg["status"] != "COMPLETED"
    assert final_bg["finished_at"]


@pytest.mark.asyncio
async def test_retry_cancelled_before_restart_stays_cancelled_and_not_executed():
    db = await get_db()
    await db.insert("lockdown_state", {"id": 1, "active": 0})
    queued, bg, _scan = await _real_retry(db)
    await db.update("background_jobs", {
        "status": "RUNNING", "started_at": OLD, "cancel_requested": 1,
    }, "job_id=?", (bg["job_id"],))
    await db.update("scan_jobs", {
        "status": "RUNNING", "started_at": OLD, "worker_id": "WRK-keep",
        "result_json": json.dumps({"partial": True}),
    }, "job_id=?", (queued["job_id"],))

    await recover_background_jobs_on_start()
    await recover_interrupted_scans()
    after_bg = await db.fetchone(
        "SELECT * FROM background_jobs WHERE job_id=?", (bg["job_id"],),
    )
    after_scan = await db.fetchone(
        "SELECT * FROM scan_jobs WHERE job_id=?", (queued["job_id"],),
    )
    assert after_bg["status"] == "CANCELLED"
    assert after_scan["status"] == "CANCELLED"
    assert json.loads(after_scan["result_json"]) == {"partial": True}
    assert after_scan["worker_id"] == "WRK-keep"

    # Repeated recovery cannot turn CANCELLED into INTERRUPTED or COMPLETED.
    await recover_background_jobs_on_start()
    await recover_interrupted_scans()
    still = await db.fetchone(
        "SELECT status FROM scan_jobs WHERE job_id=?", (queued["job_id"],),
    )
    assert still["status"] == "CANCELLED"

    # The executor refuses a non-executable retry instead of reporting success.
    with pytest.raises(ScanRetryNotExecuted) as exc:
        await execute_scan_retry(json.loads(after_bg["payload"]), "WRK-new")
    assert exc.value.scan_status == "CANCELLED"


@pytest.mark.asyncio
async def test_scheduler_does_not_mark_unexecuted_retry_completed():
    db = await get_db()
    queued, bg, _scan = await _real_retry(db)
    await db.update("scan_jobs", {"status": "CANCELLED"}, "job_id=?", (queued["job_id"],))
    await db.update("background_jobs", {"status": "RUNNING"}, "job_id=?", (bg["job_id"],))
    sched = Scheduler(bot=None)
    await sched._run_one_job(bg["job_id"])
    final_bg = await db.fetchone(
        "SELECT * FROM background_jobs WHERE job_id=?", (bg["job_id"],),
    )
    assert final_bg["status"] == "CANCELLED"
    assert final_bg["status"] != "COMPLETED"


@pytest.mark.asyncio
async def test_abandoned_scan_without_retry_still_becomes_interrupted():
    db = await get_db()
    await _insert_scan(db, "SCAN-ABANDONED", status="RUNNING")
    counts = await recover_interrupted_scans()
    assert counts["scans"] == 1
    row = await db.fetchone(
        "SELECT status FROM scan_jobs WHERE job_id='SCAN-ABANDONED'",
    )
    assert row["status"] == "INTERRUPTED"
    assert (await recover_interrupted_scans())["scans"] == 0


@pytest.mark.asyncio
async def test_startup_recovery_cancels_running_pending_and_paused_jobs_with_links():
    db = await get_db()
    await db.insert("lockdown_state", {"id": 1, "active": 0})
    for suffix, bg_status in (
        ("RUN", "RUNNING"), ("PEND", "PENDING"), ("PAUSE", "PAUSED"),
    ):
        job_id = "JOB-CANCEL-%s" % suffix
        scan_id = "SCAN-CANCEL-%s" % suffix
        await _insert_job(db, job_id, bg_status, cancel_requested=1,
                          payload={"scan_job_id": scan_id})
        await _insert_scan(db, scan_id, status="RUNNING",
                           worker_id="WRK-keep",
                           result_json=json.dumps({"partial": True}))

    counts = await recover_background_jobs_on_start()
    assert counts["cancelled"] == 3
    for suffix in ("RUN", "PEND", "PAUSE"):
        bg = await db.fetchone(
            "SELECT status FROM background_jobs WHERE job_id=?",
            ("JOB-CANCEL-%s" % suffix,),
        )
        scan = await db.fetchone(
            "SELECT status, worker_id, result_json FROM scan_jobs WHERE job_id=?",
            ("SCAN-CANCEL-%s" % suffix,),
        )
        assert bg["status"] == "CANCELLED"
        assert scan["status"] == "CANCELLED"
        assert scan["worker_id"] == "WRK-keep"
        assert json.loads(scan["result_json"]) == {"partial": True}

    await recover_interrupted_scans()
    again = await recover_background_jobs_on_start()
    assert again["cancelled"] == 0
    for suffix in ("RUN", "PEND", "PAUSE"):
        bg = await db.fetchone(
            "SELECT status FROM background_jobs WHERE job_id=?",
            ("JOB-CANCEL-%s" % suffix,),
        )
        scan = await db.fetchone(
            "SELECT status FROM scan_jobs WHERE job_id=?",
            ("SCAN-CANCEL-%s" % suffix,),
        )
        assert bg["status"] == "CANCELLED"
        assert scan["status"] == "CANCELLED"


@pytest.mark.asyncio
async def test_lockdown_release_does_not_requeue_cancelled_paused_jobs():
    from security.lockdown import release_lockdown

    db = await get_db()
    await db.insert("lockdown_state", {"id": 1, "active": 1})
    await _insert_job(db, "JOB-PAUSED-CANCEL", "PAUSED", cancel_requested=1)
    await _insert_job(db, "JOB-PAUSED-NORMAL", "PAUSED", cancel_requested=0)

    ok, _message = await release_lockdown(1001)
    assert ok is True
    cancelled = await db.fetchone(
        "SELECT status FROM background_jobs WHERE job_id='JOB-PAUSED-CANCEL'",
    )
    normal = await db.fetchone(
        "SELECT status FROM background_jobs WHERE job_id='JOB-PAUSED-NORMAL'",
    )
    assert cancelled["status"] == "CANCELLED"
    assert normal["status"] == "PENDING"


@pytest.mark.asyncio
async def test_stale_recovery_preserves_real_retry_worker_attribution():
    db = await get_db()
    queued, bg, _scan = await _real_retry(db)
    payload = json.loads(bg["payload"])
    assert "worker_id" not in payload
    await db.update("background_jobs", {
        "status": "RUNNING", "started_at": OLD,
    }, "job_id=?", (bg["job_id"],))
    await db.update("scan_jobs", {
        "status": "RUNNING", "started_at": OLD,
        "worker_id": "WRK-real-execution",
        "result_json": json.dumps({"partial": True}),
    }, "job_id=?", (queued["job_id"],))

    recovered = await recover_stale_background_jobs(grace_seconds=30)
    assert recovered == [(bg["job_id"], "INTERRUPTED")]
    scan = await db.fetchone(
        "SELECT status, worker_id, result_json FROM scan_jobs WHERE job_id=?",
        (queued["job_id"],),
    )
    assert scan["status"] == "INTERRUPTED"
    assert scan["worker_id"] == "WRK-real-execution"
    assert json.loads(scan["result_json"]) == {"partial": True}


@pytest.mark.asyncio
async def test_stale_cancelled_real_retry_preserves_worker_attribution():
    db = await get_db()
    queued, bg, _scan = await _real_retry(db)
    payload = json.loads(bg["payload"])
    assert "worker_id" not in payload
    await db.update("background_jobs", {
        "status": "RUNNING", "started_at": OLD, "cancel_requested": 1,
    }, "job_id=?", (bg["job_id"],))
    await db.update("scan_jobs", {
        "status": "RUNNING", "started_at": OLD,
        "worker_id": "WRK-cancel-real",
        "result_json": json.dumps({"partial": True}),
    }, "job_id=?", (queued["job_id"],))

    recovered = await recover_stale_background_jobs(grace_seconds=30)
    assert recovered == [(bg["job_id"], "CANCELLED")]
    scan = await db.fetchone(
        "SELECT status, worker_id, result_json FROM scan_jobs WHERE job_id=?",
        (queued["job_id"],),
    )
    assert scan["status"] == "CANCELLED"
    assert scan["worker_id"] == "WRK-cancel-real"
    assert json.loads(scan["result_json"]) == {"partial": True}
