import httpx
from unittest.mock import patch, AsyncMock
from scanner.host_scanner.host_scanner import normalize_target, scan_host, format_host_report


def test_normalize_target_host():
    url, host, parsed = normalize_target("example.com")
    assert host == "example.com"
    assert url == "https://example.com"


def test_normalize_target_ip():
    url, host, parsed = normalize_target("1.2.3.4")
    assert host == "1.2.3.4"
    assert url == "http://1.2.3.4"


async def test_scan_host_http_200(monkeypatch):
    import scanner.host_scanner.host_scanner as hs
    monkeypatch.setattr(hs, "dns_full", lambda h: {"A": {"values": ["93.184.216.34"]}, "AAAA": {"values": []}, "MX": {"values": []}, "NS": {"values": []}, "TXT": {"values": []}, "CNAME": {"values": []}})
    async def fake_http(host, original_target, normalized_url):
        return {"http_status": 200, "https_status": 200, "final_url": "https://example.com", "redirect_chain": [], "headers": {"server": "nginx"}, "content_type": "text/html", "response_time_ms": 10, "server_header": "nginx", "errors": []}
    monkeypatch.setattr(hs, "http_analyze", fake_http)
    async def fake_ip(ip):
        return {"country": "US", "isp": "X", "org": "Y", "asn": "Z", "hosting": False, "reverse_dns": "example.com"}
    async def fake_special(candidate):
        return {"host": candidate, "verified": False}

    monkeypatch.setattr("intelligence.ip_intelligence.ip_intel.ip_lookup_basic", fake_ip)
    monkeypatch.setattr("intelligence.ip_intelligence.ip_intel.rdap_lookup", AsyncMock(return_value={}))
    monkeypatch.setattr(hs, "_isp_ledger_lookup", fake_special)
    scan = await scan_host("example.com")
    assert scan["status"] == "SUCCESS"
    assert scan["http"]["https_status"] == 200
    report = format_host_report(scan)
    assert "HOST INTELLIGENCE REPORT" in report
    assert "POWERED BY DEIZZEN" in report


async def test_scan_host_ssrf_blocked(monkeypatch):
    import scanner.host_scanner.host_scanner as hs
    monkeypatch.setattr(hs, "dns_full", lambda h: {"A": {"values": ["127.0.0.1"]}, "AAAA": {"values": []}})
    scan = await scan_host("evil.example")
    assert scan["status"] == "ERROR"
    assert "Private/blocked" in str(scan["errors"])
