"""Bounded diagnostic worker pool tests."""
import asyncio
import threading
import time

import diagnostics.executor as ex


async def test_diagnostic_pool_bounds_concurrency_and_keeps_loop_responsive():
    lock = threading.Lock()
    state = {"active": 0, "max": 0, "done": 0}

    def work():
        with lock:
            state["active"] += 1
            state["max"] = max(state["max"], state["active"])
        time.sleep(0.08)
        with lock:
            state["active"] -= 1
            state["done"] += 1
        return "ok"

    ticks = []

    async def ticker():
        for _ in range(5):
            await asyncio.sleep(0.02)
            ticks.append(1)

    jobs = ex._MAX_WORKERS * 2
    t0 = time.time()
    waiter = asyncio.create_task(ticker())
    results = await asyncio.gather(*[ex.run_diagnostic(work) for _ in range(jobs)])
    await waiter
    elapsed = time.time() - t0

    assert results == ["ok"] * jobs
    assert state["done"] == jobs
    assert state["max"] <= ex._MAX_WORKERS
    assert len(ticks) == 5
    assert elapsed < 3


async def test_queued_diagnostic_can_be_cancelled():
    def slow():
        time.sleep(0.3)
        return "ok"

    tasks = [asyncio.create_task(ex.run_diagnostic(slow)) for _ in range(ex._MAX_WORKERS + 3)]
    await asyncio.sleep(0)
    last = tasks[-1]
    last.cancel()
    try:
        await last
    except asyncio.CancelledError:
        pass
    assert last.cancelled()
    await asyncio.gather(*tasks[:-1], return_exceptions=True)
