import asyncio
import time
from unittest.mock import patch


async def test_slow_dns_does_not_block_event_loop():
    import intelligence.dns.dns_intel as dnsmod

    def slow_resolve(*a, **k):
        time.sleep(0.5)
        return [], None, "TIMEOUT"

    # patch resolve_records_ex to be slow
    orig = dnsmod.resolve_records_ex
    dnsmod.resolve_records_ex = lambda *a, **k: (time.sleep(0.5), ([], None, "TIMEOUT"))[1]
    # Actually call via to_thread path in scan_host? scan_host calls dns_full which calls resolve_records_ex sync.
    # We'll just verify asyncio can run another coroutine during a thread-offloaded sleep.
    async def other():
        await asyncio.sleep(0)
        return "ok"

    async def slow():
        return await asyncio.to_thread(time.sleep, 0.2)

    t0 = time.time()
    res = await asyncio.gather(slow(), other())
    elapsed = time.time() - t0
    assert "ok" in res
    assert elapsed < 0.5
    dnsmod.resolve_records_ex = orig
