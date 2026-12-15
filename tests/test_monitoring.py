from monitoring.monitoring import run_monitoring_cycle, check_host_availability
from registry.registry import toggle_monitoring, add_or_update_host


async def test_monitoring_empty():
    await run_monitoring_cycle()  # should not raise


async def test_check_host_availability_mock(monkeypatch):
    class FakeResp:
        status_code = 200
        headers = {}
        text = ""
        content = b""
        url = "https://example.com"

    async def fake_pinned(url, **kwargs):
        return FakeResp(), [url], None

    monkeypatch.setattr("monitoring.monitoring.pinned_fetch", fake_pinned)
    status, ok = await check_host_availability("example.com")
    assert ok is True
    assert status == 200
