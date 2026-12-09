from unittest.mock import patch
from intelligence.dns.dns_intel import dns_full, resolve_records


def test_resolve_records_nxdomain(monkeypatch):
    import dns.resolver
    def raise_nx(*a, **k):
        raise dns.resolver.NXDOMAIN()
    monkeypatch.setattr("intelligence.dns.dns_intel._resolver", lambda: type("R", (), {"resolve": raise_nx, "timeout": 1, "lifetime": 1})())
    vals, err = resolve_records("nope.invalid", "A")
    assert vals == []
    assert err == "NXDOMAIN"


async def test_ip_lookup_success(monkeypatch):
    class FakeResp:
        status_code = 200
        def json(self):
            return {"status": "success", "country": "US", "isp": "X", "org": "Y", "as": "Z", "hosting": False, "reverse": "r.example"}
    class FakeClient:
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return None
        async def get(self, url):
            return FakeResp()
    monkeypatch.setattr("intelligence.ip_intelligence.ip_intel.httpx.AsyncClient", lambda **kw: FakeClient())
    from intelligence.ip_intelligence.ip_intel import ip_lookup_basic
    r = await ip_lookup_basic("8.8.8.8")
    assert r["country"] == "US"
