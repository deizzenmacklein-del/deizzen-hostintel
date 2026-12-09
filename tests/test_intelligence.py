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


def test_classify_ip():
    from intelligence.ip_intelligence.ip_intel import classify_ip
    c = classify_ip("8.8.8.8")
    assert c["valid"] is True
    assert c["version"] == 4
    assert c["public"] is True
    priv = classify_ip("127.0.0.1")
    assert priv["private"] is True
    assert priv["public"] is False


def test_detect_cdn_cloudflare():
    from intelligence.cdn_detection.cdn import detect_cdn
    r = detect_cdn({"cf-ray": "abc", "server": "cloudflare"}, "cloudflare")
    assert r["provider"] == "cloudflare"
    assert r["classification"] == "CONFIRMED"


def test_detect_server_tech():
    from intelligence.cdn_detection.cdn import detect_server_tech
    r = detect_server_tech({"server": "nginx/1.2", "x-powered-by": "PHP/8"})
    assert "Nginx" in r["technologies"]
    assert r["classification"] == "CONFIRMED"


def test_provider_key_status():
    from intelligence.providers.provider_intel import key_status
    ks = key_status()
    assert "ipinfo" in ks
    assert isinstance(ks["ipinfo"], bool)


def test_resolve_records_ex_ttl(monkeypatch):
    class FakeAns:
        rrset = type("R", (), {"ttl": 300})()
        def __iter__(self):
            return iter(["1.2.3.4"])
    class FakeResolver:
        def resolve(self, h, t):
            return FakeAns()
    monkeypatch.setattr("intelligence.dns.dns_intel._resolver", lambda *a, **k: FakeResolver())
    from intelligence.dns.dns_intel import resolve_records_ex
    vals, ttl, err = resolve_records_ex("example.com", "A")
    assert vals == ["1.2.3.4"]
    assert ttl == 300
    assert err is None
