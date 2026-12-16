"""Standalone Subdomain Discovery: provenance, priority evidence and views."""
import pytest

from bot.ui import design, discovery_view
from bot.ui.host_report import cache_rows, overview_text, section_definitions
from bot.handlers import discover_ops
from discovery.subdomain_discovery import subdomain_discovery as sd


def _candidate(host, status="LIVE", **extra):
    row = {
        "host": host,
        "status": status,
        "addresses": ["203.0.113.10"] if status == "LIVE" else [],
        "source": "priority rule",
        "sources": ["priority rule"],
        "kind": "priority" if host.split(".")[0] in ("www", "login", "captive") else "discovered",
        "level": 1,
        "discovered_at": "2026-13-01T00:00:00+00:00",
        "http": {"responded": status == "LIVE", "attempts": []},
    }
    if status == "LIVE":
        row["http"]["attempts"] = [{
            "scheme": "https", "status": 200, "url": "https://" + host,
            "final_url": "https://" + host + "/", "error": None,
        }]
    row.update(extra)
    return row


def _payload():
    candidates = [
        _candidate("www.skytrix.co.ke"),
        _candidate("login.skytrix.co.ke", status="UNRESOLVED", kind="priority"),
        _candidate("captive.skytrix.co.ke", status="UNVERIFIED", kind="priority"),
        _candidate("api.skytrix.co.ke"),
        _candidate("old.skytrix.co.ke", status="UNRESOLVED", kind="discovered"),
    ]
    result = {
        "domain": "login.skytrix.co.ke",
        "registrable_domain": "skytrix.co.ke",
        "observed_at": "2026-13-01T00:00:00+00:00",
        "candidates": candidates,
        "confirmed": ["www.skytrix.co.ke"],
        "priority": ["www.skytrix.co.ke"],
        "unverified": ["captive.skytrix.co.ke"],
        "unresolved": ["login.skytrix.co.ke", "old.skytrix.co.ke"],
        "unavailable": [],
        "rejected": [{"host": "*.skytrix.co.ke", "reason": "wildcard certificate entry"}],
        "sources": {"certificate transparency": 2, "dns": 3, "page reference": 1},
        "special_candidates": [],
        "counts": {"candidates": 5, "priority": 1, "verified": 1,
                   "unverified": 1, "failed": 2, "rejected": 1},
    }
    return {
        "job_id": "SCAN-abc123",
        "domain": "login.skytrix.co.ke",
        "status": "COMPLETED",
        "discovery": result,
        "overview": {"host": "login.skytrix.co.ke", "target": "login.skytrix.co.ke"},
    }


def test_discovery_dashboard_summarises_counts_without_a_candidate_report():
    dashboard = design.unstyle(discovery_view.dashboard(_payload()))
    assert "SUBDOMAIN DISCOVERY" in dashboard
    assert "CANDIDATES: 5" in dashboard
    assert "PRIORITY CHECKS RUN: 3" in dashboard
    assert "QUALIFIED PRIORITY: 2" in dashboard
    assert "VERIFIED WORKING: 2" in dashboard
    assert "REJECTED / NOT WORKING: 2" in dashboard
    assert "INCONCLUSIVE: 1" in dashboard
    assert "WORKING — LIMITED EVIDENCE: 0" in dashboard
    assert "REJECTED RECORDS: 1" in dashboard
    # The dashboard is a summary: candidate lists live in category views.
    assert "www.skytrix.co.ke" not in dashboard
    assert "REQUIRED PRIORITY CHECKS" not in dashboard

    verified = design.unstyle(discovery_view.category_text(_payload(), "verified"))
    assert "VERIFIED SUBDOMAINS" in verified
    assert "www.skytrix.co.ke" in verified
    priority = design.unstyle(discovery_view.category_text(_payload(), "priority"))
    assert "QUALIFIED PRIORITY" in priority
    assert "www.skytrix.co.ke" in priority
    rejected = design.unstyle(discovery_view.category_text(_payload(), "rejected"))
    assert "REJECTED / NOT WORKING" in rejected
    assert "login.skytrix.co.ke" in rejected
    assert "old.skytrix.co.ke" in rejected
    inconclusive = design.unstyle(discovery_view.category_text(_payload(), "inconclusive"))
    assert "INCONCLUSIVE" in inconclusive
    assert "captive.skytrix.co.ke" in inconclusive
    report = design.unstyle(discovery_view.full_report(_payload()))
    assert "wildcard certificate entry" in report


def test_candidate_detail_keeps_source_level_and_http_evidence():
    text = design.unstyle(discovery_view.candidate_detail(_payload(), 1))
    assert "SUBDOMAIN RESULT" in text
    assert "SOURCE: priority rule" in text
    assert "DISCOVERY LEVEL: 1" in text
    assert "HTTPS STATUS: 200 OK" in text
    assert "HTTPS FINAL URL: https://www.skytrix.co.ke/" in text


def test_full_report_contains_every_group_and_candidate_evidence():
    text = design.unstyle(discovery_view.full_report(_payload()))
    assert "FULL SUBDOMAIN DISCOVERY REPORT" in text
    assert "1. DOMAIN SUMMARY" in text
    assert "2. SOURCE COVERAGE" in text
    assert "3. REQUIRED PRIORITY CHECKS" in text
    assert "4. QUALIFIED PRIORITY HOSTS" in text
    assert "5. VERIFIED WORKING SUBDOMAINS" in text
    assert "6. WORKING — LIMITED EVIDENCE" in text
    assert "7. INCONCLUSIVE" in text
    assert "8. REJECTED / NOT WORKING" in text
    assert "9. REJECTED" in text
    assert "10. CANDIDATE EVIDENCE" in text
    assert "POWERED BY DEIZZEN 001" in text


@pytest.mark.asyncio
async def test_discovery_sources_keep_provenance_and_reject_wildcards(monkeypatch):
    async def fake_crt(domain):
        return {"www.wattex.com", "*.wattex.com"}

    monkeypatch.setattr(sd, "crtsh_subdomains", fake_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: {"api.wattex.com"})
    monkeypatch.setattr(sd, "dns_lookup", lambda host, types=("A", "AAAA"): ([], "nxdomain"))
    result = await sd.discover_subdomains(
        "wattex.com", page_hosts={"shop.wattex.com", "outside.example.com"}
    )
    by_host = {item["host"]: item for item in result["candidates"]}
    assert "www.wattex.com" in by_host
    assert "certificate transparency" in by_host["www.wattex.com"]["sources"]
    assert "dns" in by_host["api.wattex.com"]["sources"]
    assert "page reference" in by_host["shop.wattex.com"]["sources"]
    assert "outside.example.com" not in by_host
    assert any("wildcard" in item["reason"] for item in result["rejected"])


@pytest.mark.asyncio
async def test_priority_requires_a_real_http_response(monkeypatch):
    monkeypatch.setattr(sd, "crtsh_subdomains", sd.crtsh_subdomains)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: set())
    monkeypatch.setattr(
        sd, "dns_lookup",
        lambda host, types=("A", "AAAA"): (
            ([], "nxdomain") if host.startswith("deizzen-wildcard-")
            else (["203.0.113.5"], None)
        ),
    )

    async def fake_crt(domain):
        return set()

    monkeypatch.setattr(sd, "crtsh_subdomains", fake_crt)

    async def probe(host):
        if host != "www.skytrix.co.ke":
            return {"ok": False, "responded": False, "attempts": []}
        return {"ok": True, "responded": True, "scheme": "https",
                "status": 200, "final_url": "https://" + host + "/",
                "attempts": [{"scheme": "https", "status": 200,
                              "url": "https://" + host, "error": None}]}

    result = await sd.discover_subdomains("skytrix.co.ke", probe=probe,
                                          labels=["www", "api"], include_related=False)
    by_host = {item["host"]: item for item in result["candidates"]}
    assert by_host["www.skytrix.co.ke"]["status"] == "LIVE"
    assert by_host["www.skytrix.co.ke"]["priority"] is True
    assert "www.skytrix.co.ke" in result["priority"]
    # A DNS-only candidate never becomes priority.
    assert by_host["api.skytrix.co.ke"]["priority"] is False


def test_clean_target_accepts_domains_and_ips_and_rejects_malformed_text():
    assert discover_ops._clean_target("https://Login.Skytrix.co.ke/path") == "login.skytrix.co.ke"
    assert discover_ops._clean_target("skytrix.co.ke") == "skytrix.co.ke"
    # IPv4 and IPv6 targets are accepted and routed to host intelligence.
    assert discover_ops._clean_target("1.1.1.1") == "1.1.1.1"
    assert discover_ops._clean_target("2001:db8::1") == "2001:db8::1"
    assert discover_ops._is_ip_host("1.1.1.1") is True
    assert discover_ops._is_ip_host("2001:db8::1") is True
    assert discover_ops._is_ip_host("skytrix.co.ke") is False
    assert discover_ops._clean_target("two words.com") is None


def test_cache_analysis_uses_returned_headers_and_never_invents_hits():
    scan = {"http": {
        "http_status": 200,
        "cache_headers": {
            "cache-control": "public, max-age=600, s-maxage=1200, stale-while-revalidate=30",
            "age": "42",
            "etag": "W/\"abc\"",
            "cf-cache-status": "HIT",
            "vary": "Accept-Encoding",
        },
    }}
    rows = cache_rows(scan)
    rendered = design.unstyle("\n".join(
        (label + ": " + str(value)) if kind != "note" else value
        for kind, label, value in rows
    ))
    assert "Cache-Control: public, max-age=600" in rendered
    assert "Max-Age: 600 seconds" in rendered
    assert "Shared Cache Lifetime: 1200 seconds" in rendered
    assert "Stale-While-Revalidate: 30 seconds" in rendered
    assert "Age: 42" in rendered
    assert "ETag: W/\"abc\"" in rendered
    assert "CF-Cache-Status: HIT" in rendered
    assert "Vary: Accept-Encoding" in rendered
    assert "CDN cache status HIT" in rendered
    assert "no repeated request was used" in rendered


def test_first_page_has_dns_and_cache_overviews():
    scan = {
        "host": "example.com", "target": "example.com",
        "status": "SUCCESS", "timestamp": "2026-13-01T00:00:00Z",
        "ip": "93.184.216.34",
        "dns": {
            "A": {"values": ["93.184.216.34"], "ttl": 300, "error": None},
            "AAAA": {"values": [], "ttl": None, "error": "NO_ANSWER"},
            "NS": {"values": ["ns1.example.com"], "ttl": 300, "error": None},
        },
        "http": {
            "request_method": "GET", "http_status": 200, "https_status": 200,
            "final_url": "https://example.com/",
            "content_type": "text/html",
            "cache_headers": {"cache-control": "public, max-age=60", "age": "5"},
            "errors": [],
        },
    }
    text = design.unstyle(overview_text(scan))
    assert "DNS OVERVIEW" in text
    assert "A RECORDS: 93.184.216.34" in text
    assert "NAMESERVERS: ns1.example.com" in text
    assert "HTTP CACHE" in text
    assert "CACHE-CONTROL: public, max-age=60" in text
    assert "NO-ANSWER" not in text


def test_http_section_uses_the_cache_analysis():
    scan = {
        "host": "example.com",
        "http": {
            "tested_url": "https://example.com/",
            "http_status": 200,
            "cache_headers": {"cache-control": "max-age=30", "age": "2"},
            "security_headers": {"present": [], "missing": []},
            "errors": [],
        },
    }
    sections = {item["key"]: item for item in section_definitions(scan, full=True)}
    labels = [label for _kind, label, _value in sections["http"]["rows"]]
    assert any("Cache-Control" in label for label in labels)
    assert any("Max-Age" in label for label in labels)
    assert any("Cache interpretation" in label for label in labels)


@pytest.mark.asyncio
async def test_wildcard_dns_is_not_reported_as_a_verified_subdomain(monkeypatch):
    async def fake_crt(domain):
        return set()

    monkeypatch.setattr(sd, "crtsh_subdomains", fake_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: set())

    def fake_lookup(host, types=("A", "AAAA")):
        return (["203.0.113.50"], None)

    monkeypatch.setattr(sd, "dns_lookup", fake_lookup)

    async def probe(host):
        return {"ok": True, "responded": True, "scheme": "https",
                "status": 200, "final_url": "https://" + host + "/",
                "attempts": [{"scheme": "https", "status": 200,
                              "url": "https://" + host, "error": None}]}

    result = await sd.discover_subdomains("wild.test", probe=probe,
                                          labels=["www"], include_related=False)
    assert result["wildcard"] is True
    assert result["confirmed"] == []
    assert result["priority"] == []
    www = next(item for item in result["candidates"] if item["host"] == "www.wild.test")
    assert www["wildcard"] is True
    assert www["status"] == sd.UNVERIFIED
    assert www["priority"] is False
    text = design.unstyle(discovery_view.category_text(
        {"job_id": "SCAN-wild", "discovery": result}, "limited",
    ))
    assert "WORKING — LIMITED EVIDENCE" in text
    assert "wildcard default" in text
    dashboard = design.unstyle(discovery_view.dashboard({
        "job_id": "SCAN-wild", "discovery": result,
    }))
    assert "VERIFIED WORKING: 0" in dashboard
    assert "WORKING — LIMITED EVIDENCE: 1" in dashboard
    assert "INCONCLUSIVE: 0" in dashboard


class _FakeMessage:
    def __init__(self):
        self.sent = []
        self.edits = []
        self.id = 1

    async def reply_text(self, text, **kwargs):
        self.sent.append((text, kwargs))
        return self

    async def edit_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self


class _FakeUpdate:
    def __init__(self, tg_id=1001):
        self.effective_user = type("User", (), {"id": tg_id})()
        self.effective_message = _FakeMessage()
        self.message = self.effective_message


@pytest.mark.asyncio
async def test_run_discovery_stores_one_session_and_sends_overview_then_dashboard(monkeypatch):
    from bot.scan_cache import load_scan, list_scans
    from bot.ui.formatting import plain
    from scanner.host_scanner import host_scanner
    from bot.handlers import discover_ops

    async def fake_scan(target, mode="auto", options=None, job_id=None, progress=None):
        return {
            "host": target, "target": target, "timestamp": "2026-13-01T00:00:00Z",
            "status": "SUCCESS", "dns": {"A": {"values": ["203.0.113.10"]}},
            "http": {"http_status": 200, "https_status": 200,
                     "final_url": "https://skytrix.co.ke/", "errors": [],
                     "cache_headers": {"cache-control": "public, max-age=60"}},
            "ip_intel": {}, "errors": [],
        }

    discovery = {
        "domain": "skytrix.co.ke",
        "registrable_domain": "skytrix.co.ke",
        "observed_at": "2026-13-01T00:00:00+00:00",
        "candidates": [_candidate("www.skytrix.co.ke")],
        "confirmed": ["www.skytrix.co.ke"],
        "priority": ["www.skytrix.co.ke"],
        "unverified": [], "unresolved": [], "unavailable": [],
        "rejected": [], "sources": {"dns": 1}, "counts": {
            "candidates": 1, "priority": 1, "verified": 1,
            "unverified": 0, "failed": 0, "rejected": 0,
        },
    }

    async def fake_discover(host, **kwargs):
        return discovery

    async def fake_recursive(*args, **kwargs):
        return {"hosts": {}, "by_depth": {}, "total": 0}

    async def fake_probe(result, probe, limit=20, cancel_check=None):
        return result

    monkeypatch.setattr(host_scanner, "scan_host", fake_scan)
    monkeypatch.setattr(discover_ops, "discover_subdomains", fake_discover)
    monkeypatch.setattr(discover_ops, "recursive_discover", fake_recursive)
    monkeypatch.setattr(discover_ops, "probe_candidates", fake_probe)

    update = _FakeUpdate()
    await discover_ops.run_discovery(update, None, "skytrix.co.ke")

    message = update.effective_message
    assert message.edits
    assert any("SUBDOMAIN DISCOVERY OVERVIEW" in design.unstyle(text)
               for text, _kw in message.edits)
    dashboard = design.unstyle(plain("\n".join(text for text, _kw in message.sent)))
    assert "DISCOVERY DASHBOARD" in dashboard
    assert "www.skytrix.co.ke" not in dashboard
    assert "CANDIDATES: 1" in dashboard
    jobs = list(list_scans())
    loaded = await load_scan(jobs[-1])
    assert loaded["kind"] == "DISCOVERY"
    assert loaded["result"]["domain"] == "skytrix.co.ke"
