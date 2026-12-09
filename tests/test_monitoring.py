from monitoring.monitoring import run_monitoring_cycle, check_host_availability
from registry.registry import toggle_monitoring, add_or_update_host


async def test_monitoring_empty():
    await run_monitoring_cycle()  # should not raise


async def test_check_host_availability_mock(monkeypatch):
    class FakeResp:
        status_code = 200
    class FakeClient:
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return None
        async def get(self, url):
            return FakeResp()
    monkeypatch.setattr("monitoring.monitoring.httpx.AsyncClient", lambda **kw: FakeClient())
    status, ok = await check_host_availability("example.com")
    assert ok is True
    assert status == 200
