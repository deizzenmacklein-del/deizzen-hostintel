import asyncio
from workers.scheduler import Scheduler, register_job_handler


async def test_scheduler_start_stop(monkeypatch):
    import monitoring.monitoring as mm
    monkeypatch.setattr(mm, "run_monitoring_cycle", lambda: _async_noop())
    async def _async_noop():
        return None
    sched = Scheduler(bot=None)
    await sched.start()
    assert sched.running is True
    await sched.stop()
    assert sched.running is False


async def test_enqueue_and_process(monkeypatch):
    import monitoring.monitoring as mm
    async def _noop():
        return None
    monkeypatch.setattr(mm, "run_monitoring_cycle", _noop)

    results = {}
    async def handler(row, payload, bot):
        results[row["job_id"]] = payload.get("x")
        return "done"
    register_job_handler("dummy", handler)

    sched = Scheduler(bot=None)
    await sched.start()
    job_id = await sched.enqueue_job(1001, "dummy", target="t", payload={"x": 42})
    # wait for processing
    for _ in range(50):
        await asyncio.sleep(0.1)
        db = await __import__("database.db", fromlist=["get_db"]).get_db()
        row = await db.fetchone("SELECT status FROM background_jobs WHERE job_id=?", (job_id,))
        if row and row["status"] == "COMPLETED":
            break
    db = await __import__("database.db", fromlist=["get_db"]).get_db()
    row = await db.fetchone("SELECT status, result_summary FROM background_jobs WHERE job_id=?", (job_id,))
    await sched.stop()
    assert row["status"] == "COMPLETED"
    assert results[job_id] == 42


async def test_cancel_job(monkeypatch):
    import monitoring.monitoring as mm
    async def _noop():
        return None
    monkeypatch.setattr(mm, "run_monitoring_cycle", _noop)
    sched = Scheduler(bot=None)
    await sched.start()
    job_id = await sched.enqueue_job(1001, "dummy2", target="t")
    ok, msg = await sched.cancel_job(job_id, 1001)
    await sched.stop()
    assert ok is True
