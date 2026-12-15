"""Real-time-first acceptance tests.

These are controlled tests.  DNS, HTTP and RDAP are replaced by deterministic
fakes, so no public host is contacted.  The registry and database are real.
The tests show the decision logic and the persistence behaviour; they are not
a live internet test.
"""
import json
import uuid

from database.db import get_db, now_iso
from intelligence.realtime import (
    DATA_HISTORICAL,
    DNS_APP_UNAVAILABLE,
    DNS_AVAILABLE,
    DNS_NOT_CONFIGURED,
    DNS_PROPAGATION,
    classify_dns_state,
    summarize_providers,
    validate_target,
)
from intelligence.historical_comparison import compare_host_scans
from registry.registry import get_registry_history, update_from_scan
from bot.scan_cache import clear_cache, load_scan
import scanner.host_scanner.host_scanner as hs


def _dns(a=None, error=None, comparison="CONSISTENT"):
    return {
        "A": {"values": a or [], "ttl": 300, "error": error,
              "queried_at": now_iso()},
        "AAAA": {"values": [], "ttl": 300, "error": None, "queried_at": now_iso()},
        "CNAME": {"values": [], "ttl": None, "error": "NO_ANSWER"},
        "NS": {"values": ["ns1.example"], "ttl": 3600, "error": None},
        "TXT": {"values": [], "ttl": None, "error": "NO_ANSWER"},
        "MX": {"values": [], "ttl": None, "error": "NO_ANSWER"},
        "observed_at": now_iso(),
        "timestamp": now_iso(),
        "resolver_comparison": {
            "default": a or [],
            "google": a or [],
            "cloudflare": a or [],
            "consistent": comparison == "CONSISTENT",
            "status": comparison,
            "results": [],
        },
    }


def _http(status=None, errors=None):
    return {
        "http_status": None,
        "https_status": status,
        "final_url": None,
        "redirect_chain": [],
        "headers": {},
        "content_type": None,
        "response_time_ms": 12 if status is not None else None,
        "server_header": "test-server" if status is not None else None,
        "observed_at": now_iso(),
        "errors": errors or [],
    }


async def _registration(host):
    return {
        "status": "REGISTERED (RDAP)",
        "source": "RDAP (rdap.org)",
        "queried_domain": "example",
        "registrar": "Test Registrar",
        "registered_at": "2026-01-01T00:00:00Z",
        "observed_at": now_iso(),
    }


async def _no_registration(host):
    return {
        "status": "NOT FOUND (RDAP)",
        "source": "RDAP (rdap.org)",
        "queried_domain": "example",
        "observed_at": now_iso(),
    }


def _patch(monkeypatch, dns, http, registration=_registration):
    monkeypatch.setattr(hs, "dns_full", lambda host: dns)
    monkeypatch.setattr(hs, "domain_registration", registration)

    async def fake_http(host, target, url):
        return http

    async def fake_ip(ip):
        return {
            "ip": ip, "country": "US", "isp": "Test", "org": "Test",
            "asn": "AS1", "classification": {"valid": True, "public": True},
            "observed_at": now_iso(),
        }

    async def fake_rdap(ip):
        return {}

    monkeypatch.setattr(hs, "http_analyze", fake_http)
    monkeypatch.setattr(hs, "ip_lookup_basic", fake_ip)
    monkeypatch.setattr(hs, "rdap_lookup", fake_rdap)


async def test_unknown_host_is_scanned_without_a_registry_record(monkeypatch):
    host = f"fresh-{uuid.uuid4().hex[:8]}.example"
    _patch(monkeypatch, _dns(["93.184.216.34"]), _http(200))

    db = await get_db()
    before = await db.fetchone("SELECT COUNT(*) c FROM registry_entries")
    scan = await hs.scan_host(host)

    assert scan["status"] == "SUCCESS"
    assert scan["host"] == host
    assert scan["freshness"]["data_class"] == "LIVE RESULT"
    assert scan["freshness"]["live"] is True
    assert scan["started_at"] and scan["completed_at"]
    assert scan["dns_state"]["state"] == DNS_AVAILABLE
    assert scan["freshness"]["observations"]["dns_observed_at"]
    after = await db.fetchone("SELECT COUNT(*) c FROM registry_entries")
    assert after["c"] == before["c"]  # scan_host itself has no registry side effect


async def test_newly_configured_host_is_investigated_and_registration_is_evidence(monkeypatch):
    host = f"new-{uuid.uuid4().hex[:8]}.example"
    _patch(monkeypatch, _dns(["93.184.216.34"]), _http(200))
    scan = await hs.scan_host(host)
    assert scan["registration"]["status"] == "REGISTERED (RDAP)"
    assert scan["dns_state"]["flags"]["registration_verified"] is True
    assert scan["dns_state"]["flags"]["dns_records_available"] is True


async def test_dns_records_without_a_web_server_are_reported_accurately(monkeypatch):
    host = f"noservice-{uuid.uuid4().hex[:8]}.example"
    _patch(monkeypatch, _dns(["93.184.216.34"]), _http(None, ["https: connect_failed"]))
    scan = await hs.scan_host(host)
    assert scan["dns_state"]["state"] == DNS_APP_UNAVAILABLE
    assert scan["dns_state"]["flags"]["host_resolves"] is True
    number, is_new, reason = await update_from_scan(scan)
    assert number is not None and is_new is True
    assert "DNS answer" in reason or "qualifies" in reason


async def test_http_403_is_a_responding_server_not_offline(monkeypatch):
    host = f"forbidden-{uuid.uuid4().hex[:8]}.example"
    _patch(monkeypatch, _dns(["93.184.216.34"]), _http(403))
    scan = await hs.scan_host(host)
    assert scan["status"] == "SUCCESS"
    assert scan["dns_state"]["state"] == DNS_AVAILABLE
    assert "403" in scan["dns_state"]["application_state"]
    assert "403" not in str(scan["dns_state"]["state"])


async def test_http_200_is_responding_without_claiming_health(monkeypatch):
    host = f"healthy-{uuid.uuid4().hex[:8]}.example"
    _patch(monkeypatch, _dns(["93.184.216.34"]), _http(200))
    scan = await hs.scan_host(host)
    assert scan["dns_state"]["application_state"].startswith("HTTP RESPONDING (status 200)")
    assert "health not proven" in scan["dns_state"]["application_state"]


async def test_no_dns_records_is_not_registered(monkeypatch):
    host = f"nodns-{uuid.uuid4().hex[:8]}.example"
    _patch(
        monkeypatch, _dns([], error="NXDOMAIN"),
        _http(None, ["https: dns failed"]), registration=_no_registration,
    )
    db = await get_db()
    scan = await hs.scan_host(host)
    assert scan["dns_state"]["state"] == DNS_NOT_CONFIGURED
    number, is_new, reason = await update_from_scan(scan)
    assert number is None and is_new is False
    assert "no DNS answer" in reason
    row = await db.fetchone("SELECT * FROM registry_entries WHERE host=?", (host,))
    assert row is None


async def test_every_requested_scan_runs_fresh_checks(monkeypatch):
    host = f"freshness-{uuid.uuid4().hex[:8]}.example"
    calls = {"count": 0}

    def counting_dns(hostname):
        calls["count"] += 1
        return _dns(["93.184.216.34"])

    _patch(monkeypatch, _dns(["93.184.216.34"]), _http(200))
    monkeypatch.setattr(hs, "dns_full", counting_dns)

    first = await hs.scan_host(host)
    second = await hs.scan_host(host)

    assert calls["count"] == 2
    assert first["freshness"]["live"] and second["freshness"]["live"]
    assert first["data_class"] == "LIVE RESULT"
    assert first["completed_at"] != second["completed_at"]


async def test_first_discovery_creates_and_next_scan_updates_one_record(monkeypatch):
    host = f"registry-{uuid.uuid4().hex[:8]}.example"
    state = {"status": 403}
    _patch(monkeypatch, _dns(["93.184.216.34"]), _http(403))

    async def changing_http(hostname, target, url):
        return _http(state["status"])

    monkeypatch.setattr(hs, "http_analyze", changing_http)

    first = await hs.scan_host(host)
    number, is_new, _ = await update_from_scan(first)
    assert number is not None and is_new is True

    state["status"] = 200
    second = await hs.scan_host(host)
    number2, is_new2, _ = await update_from_scan(second)
    assert number2 == number and is_new2 is False

    db = await get_db()
    row = await db.fetchone("SELECT COUNT(*) c FROM registry_entries WHERE host=?", (host,))
    assert row["c"] == 1
    history = await get_registry_history(host)
    assert any(
        h["field_name"] == "http_status" and h["old_value"] == "403"
        and h["new_value"] == "200"
        for h in history
    )


async def test_live_cached_and_historical_results_are_distinct(monkeypatch):
    host = f"classes-{uuid.uuid4().hex[:8]}.example"
    _patch(monkeypatch, _dns(["93.184.216.34"]), _http(200))
    live = await hs.scan_host(host)
    assert live["freshness"]["data_class"] == "LIVE RESULT"

    diff = compare_host_scans(live, live)
    assert diff["data_class"] == DATA_HISTORICAL
    assert diff["new_observed_at"] == live["completed_at"]

    clear_cache()
    db = await get_db()
    job_id = "JOB-" + uuid.uuid4().hex[:12]
    await db.insert("scan_jobs", {
        "job_id": job_id, "user_telegram_id": 42, "scan_type": "HOST_SCAN",
        "target": host, "status": "COMPLETED", "created_at": now_iso(),
        "result_json": json.dumps(live),
    })
    cached = await load_scan(job_id)
    assert cached is not None
    assert cached["data_class"] == "CACHED INTELLIGENCE"


async def test_resolver_disagreement_is_not_reported_as_offline(monkeypatch):
    host = f"split-{uuid.uuid4().hex[:8]}.example"
    _patch(
        monkeypatch, _dns(["93.184.216.34"], comparison="DISAGREEMENT"),
        _http(None, ["https: connect_failed"]),
    )
    scan = await hs.scan_host(host)
    assert scan["dns_state"]["state"] == DNS_PROPAGATION
    assert "not proof" in scan["dns_state"]["detail"]
    assert "offline" in scan["dns_state"]["detail"]


async def test_responding_host_with_varying_resolver_answers_is_not_offline(monkeypatch):
    host = f"cdn-{uuid.uuid4().hex[:8]}.example"
    _patch(monkeypatch, _dns(["93.184.216.34"], comparison="DISAGREEMENT"), _http(200))
    scan = await hs.scan_host(host)
    assert scan["dns_state"]["state"] == DNS_AVAILABLE
    assert scan["dns_state"]["flags"]["resolver_answers_differ"] is True
    assert "load balancing" in scan["dns_state"]["detail"]


def test_validate_target_accepts_hosts_and_rejects_bad_input():
    assert validate_target("example.com")[0] is True
    assert validate_target("https://example.com/path")[0] is True
    assert validate_target("1.1.1.1")[0] is True
    assert validate_target("https://user:pass@example.com")[0] is False
    assert validate_target("bad host")[0] is False
    assert validate_target("")[0] is False


def test_provider_summary_marks_unavailable_and_conflicting_sources():
    bundle = {
        "ipinfo": {"provider": "ipinfo", "status": "UNAVAILABLE",
                   "available": False, "error": "key missing",
                   "observed_at": "2026-01-01T00:00:00Z"},
        "shodan": {"provider": "shodan", "status": "COMPLETED",
                   "available": True, "conflict": True,
                   "conflict_detail": "provider reported 2.2.2.2",
                   "observed_at": "2026-01-01T00:00:00Z"},
    }
    summary = summarize_providers(bundle)
    assert summary["unavailable"] == 1
    assert summary["conflicts"][0]["provider"] == "shodan"
    assert summary["source_status"] == "PARTIAL"
    assert "primary evidence" in summary["note"]


def test_classify_dns_state_keeps_registration_and_dns_facts_separate():
    result = classify_dns_state(
        _dns([], error=None),
        _http(None),
        {"status": "REGISTERED (RDAP)", "queried_domain": "example.com"},
        None,
        hostname="example.com",
    )
    assert result["state"] == "DOMAIN REGISTRATION VERIFIED"
    assert result["flags"]["registration_verified"] is True
    assert result["flags"]["dns_records_available"] is False


def test_registered_parent_does_not_hide_a_missing_subdomain():
    result = classify_dns_state(
        _dns([], error="NXDOMAIN"), _http(None),
        {"status": "REGISTERED (RDAP)", "queried_domain": "example.com"},
        None, hostname="missing.example.com",
    )
    assert result["state"] == DNS_NOT_CONFIGURED
    assert result["flags"]["registration_verified"] is True


def test_registered_domain_with_a_dns_timeout_is_lookup_failed():
    result = classify_dns_state(
        _dns([], error="TIMEOUT"), _http(None),
        {"status": "REGISTERED (RDAP)", "queried_domain": "example.com"},
        None, hostname="example.com",
    )
    assert result["state"] == "LOOKUP FAILED OR TIMED OUT"
    assert result["flags"]["lookup_failed"] is True
