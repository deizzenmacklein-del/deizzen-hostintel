"""Permanent tests for non-blocking DNS and provider behaviour.

These use the real event-loop resolver path (loop.getaddrinfo) with a patched
``socket.getaddrinfo`` so the test controls latency without real DNS.
"""
import asyncio
import socket
import time

import pytest

import security.ssrf as ssrf


class FakeLoop:
    """Minimal loop stand-in that records getaddrinfo concurrency."""

    def __init__(self, delay=0.05, ips=("93.184.216.34",), error=None):
        self.delay = delay
        self.ips = ips
        self.error = error
        self.active = 0
        self.max_active = 0
        self.calls = 0

    async def getaddrinfo(self, host, port, type=0):
        self.calls += 1
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            await asyncio.sleep(self.delay)
        finally:
            self.active -= 1
        if self.error:
            raise self.error
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in self.ips]


async def test_slow_dns_does_not_block_event_loop(monkeypatch):
    def slow_getaddrinfo(host, port, *a, **k):
        time.sleep(0.3)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", slow_getaddrinfo)
    ticks = []

    async def ticker():
        for _ in range(5):
            await asyncio.sleep(0.02)
            ticks.append(time.time())

    t0 = time.time()
    info = asyncio.create_task(ssrf.resolve_and_check_async("example.com"))
    await ticker()
    ticks_before_dns = len(ticks)
    result = await info
    assert result[0] is True
    assert ticks_before_dns == 5
    assert time.time() - t0 < 2
    assert ticks[-1] - t0 < 0.2  # loop stayed responsive while DNS slept


async def test_multiple_dns_lookups_respect_limit(monkeypatch):
    fake = FakeLoop(delay=0.05)
    monkeypatch.setattr(ssrf, "DNS_CONCURRENCY", 3)
    ssrf._dns_semaphores.clear()
    monkeypatch.setattr(ssrf.asyncio, "get_running_loop", lambda: fake)
    results = await asyncio.gather(*[
        ssrf.resolve_and_check_async(f"h{i}.example") for i in range(10)
    ])
    assert all(r[0] for r in results)
    assert fake.calls == 10
    assert fake.max_active <= 3


async def test_dns_timeout_returns_error(monkeypatch):
    fake = FakeLoop(delay=1.0)
    ssrf._dns_semaphores.clear()
    monkeypatch.setattr(ssrf.asyncio, "get_running_loop", lambda: fake)
    ok, ips, err = await ssrf.resolve_and_check_async("slow.example", timeout=0.05)
    assert ok is False
    assert ips == []
    assert err == "dns_timeout"


async def test_dns_failure_is_meaningful(monkeypatch):
    fake = FakeLoop(delay=0.0, error=socket.gaierror("no such host"))
    ssrf._dns_semaphores.clear()
    monkeypatch.setattr(ssrf.asyncio, "get_running_loop", lambda: fake)
    ok, ips, err = await ssrf.resolve_and_check_async("nope.invalid")
    assert ok is False
    assert err.startswith("dns_error:")


async def test_dns_cancellation_stops_work(monkeypatch):
    started = asyncio.Event()

    class HangingLoop:
        async def getaddrinfo(self, host, port, type=0):
            started.set()
            await asyncio.sleep(30)

    ssrf._dns_semaphores.clear()
    monkeypatch.setattr(ssrf.asyncio, "get_running_loop", lambda: HangingLoop())
    task = asyncio.create_task(ssrf.resolve_and_check_async("hang.example"))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert task.cancelled()


async def test_slow_provider_does_not_freeze_bot(monkeypatch):
    import intelligence.providers.provider_intel as pi

    class SlowClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url):
            await asyncio.sleep(0.2)
            raise RuntimeError("simulated slow provider")

    monkeypatch.setattr(pi.httpx, "AsyncClient", SlowClient)
    ticks = []

    async def ticker():
        for _ in range(5):
            await asyncio.sleep(0.02)
            ticks.append(1)

    t0 = time.time()
    provider_task = asyncio.create_task(pi.provider_intel_bundle("example.com", "93.184.216.34"))
    await ticker()
    assert len(ticks) == 5
    assert time.time() - t0 < 0.18
    await provider_task
