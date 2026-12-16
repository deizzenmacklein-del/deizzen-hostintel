"""Response intelligence, namespace, evidence and relationship tests."""
import json

import pytest

from bot.ui import design, discovery_view
from discovery.response_intel import analytics, captive, evidence, graph, miner, namespace
from discovery.response_intel.extractor import extract_references, hosts_from_san
from discovery.subdomain_discovery import subdomain_discovery as sd


class FakeResponse:
    def __init__(self, status, body="", url="https://example.com/", headers=None):
        self.status_code = status
        self.content = body.encode("utf-8")
        self.text = body
        self.url = url
        self.headers = headers or {"content-type": "text/html"}


def fake_fetch(mapping, calls=None):
    async def fetch(url, trace=None):
        if calls is not None:
            calls.append(url)
        item = mapping.get(url)
        if item is None:
            return None, [url], "connect_failed: not mocked"
        status, body, final_url, headers = item
        if trace is not None:
            trace.append({"url": url, "status": status, "location": None})
        return FakeResponse(status, body, final_url or url, headers), [url], None
    return fetch


def test_html_js_css_and_json_references_keep_provenance():
    html = (
        '<html><head><title>Wattex</title>'
        '<link rel="canonical" href="https://www.wattex.com/">'
        '</head><body>'
        '<a href="https://api.wattex.com/v1?token=SECRET">API</a>'
        '<script src="//cdn.example.net/app.js"></script>'
        '<link rel="stylesheet" href="/static/site.css">'
        '<div data-endpoint="/api/v2" data-token="SECRET"></div>'
        '</body></html>'
    )
    refs = extract_references(
        html, base_url="https://wattex.com/",
        content_type="text/html", source_url="https://wattex.com/?api_key=SECRET",
    )
    hosts = {item["host"] for item in refs}
    assert {"api.wattex.com", "cdn.example.net", "wattex.com"} <= hosts
    rendered = json.dumps(refs)
    assert "SECRET" not in rendered
    api = next(item for item in refs if item["host"] == "api.wattex.com")
    assert api["source_url"].startswith("https://wattex.com/?api_key=redacted")
    assert api["location"] == "a[href]"


def test_nested_json_extraction_uses_structural_paths_and_redacts_secrets():
    payload = {
        "services": [
            {"endpoint": "https://api.example.com/v1?api_key=SECRET",
             "name": "API"},
            {"endpoint": "https://example.com/login"},
        ],
        "related_hosts": ["db.example.net"],
        "invalid": "not a host",
    }
    refs = extract_references(
        json.dumps(payload), base_url="https://example.com/",
        content_type="application/json", source_url="https://example.com/prices.json",
    )
    api = next(item for item in refs if item["host"] == "api.example.com")
    assert api["location"].startswith('$["services"][0]["endpoint"]')
    assert "SECRET" not in json.dumps(refs)
    assert any(item["host"] == "db.example.net" for item in refs)


def test_extraction_does_not_turn_asset_filenames_into_hosts():
    refs = extract_references(
        'jquery.min.js style.css photo.png app.json',
        base_url="https://example.com/", content_type="text/plain",
    )
    hosts = {item["host"] for item in refs}
    assert "jquery.min.js" not in hosts
    assert "style.css" not in hosts
    assert "photo.png" not in hosts


def test_captive_portal_200_is_not_attributed_to_the_original_destination():
    resources = [{
        "url": "http://connectivitycheck.gstatic.com/generate_204",
        "final_url": "http://login.wifi/login?dst=http%3A%2F%2Fconnectivitycheck.gstatic.com",
        "status": 200,
        "expected_status": 204,
        "title": "Wi-Fi Login",
        "text_sample": "<form><input type='password' name='pass'></form>",
        "references": [{"host": "portal.wifi"}, {"host": "cdn.portal.wifi"}],
    }]
    result = captive.detect_captive_portal("connectivitycheck.gstatic.com", resources)
    assert result["intercepted"] is True
    assert result["portal_host"] == "login.wifi"
    assert "expected HTTP 204, received 200" in result["indicators"]
    assert "Wi-Fi Login" not in json.dumps(result)
    assert result["embedded_hosts"] == ["portal.wifi", "cdn.portal.wifi"]


def test_custom_namespace_nxdomain_is_inconclusive_not_rejected():
    candidate = namespace.apply_namespace({
        "host": "knet.spot", "status": "UNRESOLVED", "addresses": [],
        "error": "nxdomain", "http": {"responded": False},
    })
    assert candidate["status"] == "UNVERIFIED"
    assert candidate["namespace"] == "LOCAL / NON-PUBLIC"
    assert discovery_view.candidate_category(candidate) == discovery_view.INCONCLUSIVE
    assert "LOCAL / NON-PUBLIC" in discovery_view.candidate_label(candidate)


def test_private_address_is_not_promoted_to_a_public_verified_host():
    candidate = namespace.apply_namespace({
        "host": "router.local", "status": "LIVE", "addresses": ["192.168.1.1"],
        "http": {"responded": True, "status": 200},
    })
    assert candidate["status"] == "UNVERIFIED"
    assert candidate["local_namespace"] is True
    assert namespace.namespace_for("router.local", ["192.168.1.1"]) == namespace.LOCAL


@pytest.mark.asyncio
async def test_miner_reuses_scan_body_and_fetches_contextual_resources():
    overview = {
        "host": "wattex.com",
        "ip": "93.184.216.34",
        "dns": {"A": {"values": ["93.184.216.34"]}},
        "http": {
            "https_status": 200,
            "http_status": 200,
            "final_url": "https://wattex.com/",
            "content_type": "text/html",
            "body_snippet": '<a href="https://shop.wattex.com/">Shop</a>',
            "headers": {"server": "nginx"},
        },
    }
    calls = []
    fetch = fake_fetch({
        "https://wattex.com/prices.json": (
            200, '{"services":[{"endpoint":"https://api.wattex.com/v1"}]}',
            "https://wattex.com/prices.json", {"content-type": "application/json"},
        ),
        "https://wattex.com/robots.txt": (
            200, "User-agent: *\nDisallow:", "https://wattex.com/robots.txt",
            {"content-type": "text/plain"},
        ),
        "https://wattex.com/sitemap.xml": (
            404, "not found", "https://wattex.com/sitemap.xml",
            {"content-type": "text/html"},
        ),
        "https://wattex.com/manifest.json": (
            404, "not found", "https://wattex.com/manifest.json",
            {"content-type": "text/html"},
        ),
    }, calls)
    intel = await miner.mine_target("wattex.com", overview=overview, fetch=fetch)
    assert intel["resources"][0]["reused_from_scan"] is True
    assert any("prices.json" in url for url in calls)
    assert "shop.wattex.com" in intel["hosts"]
    assert "api.wattex.com" in intel["hosts"]
    assert intel["analytics"]["resources_ok"] >= 1
    assert intel["captive_portal"]["intercepted"] is False
    assert intel["captive_portal"]["status"] == "NO INTERCEPTION SIGNAL"


@pytest.mark.asyncio
async def test_miner_does_not_request_a_local_only_namespace_from_the_vps(monkeypatch):
    calls = []

    async def forbidden(url, trace=None):
        calls.append(url)
        raise AssertionError("local-only target must not be requested")

    async def fake_provider(target, fetch=None, cancel_check=None):
        return {
            "provider": "WISPMAN", "target": target, "domains": [],
            "tested": 0, "reachable": 0, "status": "NO PROVIDER RESPONSE",
        }

    monkeypatch.setattr(miner.hotspot, "investigate", fake_provider)
    intel = await miner.mine_target("knet.spot", overview={"host": "knet.spot"}, fetch=forbidden)
    assert calls == []
    assert intel["resources"] == []
    assert intel["namespace"] == namespace.LOCAL
    assert intel["captive_portal"]["status"] == "NOT TESTED"
    assert intel["provider_intel"]["provider"] == "WISPMAN"


def test_correlated_http_and_https_are_not_double_counted():
    https_only = evidence.score_evidence({"dns": True, "https": True, "expected_response": True})
    both = evidence.score_evidence({"dns": True, "http": True, "https": True, "expected_response": True})
    assert both["score"] == https_only["score"]
    assert len([c for c in both["components"] if c["evidence"] == "transport"]) == 1


def test_captive_candidate_has_lower_confidence_and_is_not_priority():
    base = {
        "host": "www.example.com", "status": "LIVE",
        "addresses": ["203.0.113.10"],
        "http": {"responded": True, "attempts": [
            {"scheme": "https", "status": 200, "final_url": "https://www.example.com/"},
        ]},
    }
    normal = evidence.confidence_for_candidate(dict(base))
    captive_candidate = evidence.confidence_for_candidate(dict(base, captive=True))
    assert normal["confidence"] > captive_candidate["confidence"]
    assert sd.qualifies_as_priority(base) is True
    assert sd.qualifies_as_priority(dict(base, captive=True)) is False


def test_graph_marks_shared_address_as_correlation_not_ownership():
    discovery = {
        "domain": "example.com",
        "candidates": [
            {"host": "www.example.com", "status": "LIVE", "addresses": ["203.0.113.10"]},
            {"host": "api.example.com", "status": "LIVE", "addresses": ["203.0.113.10"]},
        ],
        "response_intel": {"references": [{"host": "cdn.example.net", "location": "a[href]",
                                           "source_url": "https://example.com/"}]},
    }
    graph_data = graph.build_relationships(
        discovery,
        overview={"host": "example.com", "cert_san": ["www.example.com"],
                  "dns": {"NS": {"values": ["ns1.example.com"]}}},
    )
    relations = {edge["relation"] for edge in graph_data["edges"]}
    assert "shares_address" in relations
    assert "certificate_names" in relations
    assert "references" in relations
    shared = graph.shared_addresses(graph_data)[0]
    assert "not proof of common ownership" in shared["evidence"][0]
    assert graph_data["summary"]["total"] == len(graph_data["edges"])


def test_historical_comparison_reports_real_changes_without_rewriting_old_data():
    previous = {
        "domain": "example.com", "observed_at": "2026-01-01T00:00:00Z",
        "candidates": [
            {"host": "www.example.com", "status": "LIVE", "addresses": ["203.0.113.1"]},
            {"host": "old.example.com", "status": "LIVE", "addresses": ["203.0.113.2"]},
        ],
    }
    current = {
        "domain": "example.com", "observed_at": "2026-01-02T00:00:00Z",
        "candidates": [
            {"host": "www.example.com", "status": "UNVERIFIED", "addresses": ["203.0.113.9"]},
            {"host": "api.example.com", "status": "LIVE", "addresses": ["203.0.113.3"]},
        ],
    }
    history = analytics.compare_discoveries(previous, current)
    assert history["new_hosts"] == ["api.example.com"]
    assert history["removed_hosts"] == ["old.example.com"]
    assert history["status_changes"][0]["host"] == "www.example.com"
    assert history["address_changes"][0]["added"] == ["203.0.113.9"]
    assert "STATUS CHANGES: 1" in history["summary"]


@pytest.mark.asyncio
async def test_augment_discovery_adds_evidence_and_keeps_existing_status(monkeypatch):
    from discovery.response_intel import integration

    result = {
        "domain": "wattex.com", "registrable_domain": "wattex.com",
        "job_id": "SCAN-augment", "observed_at": "2026-01-01T00:00:00Z",
        "candidates": [{
            "host": "www.wattex.com", "status": "LIVE", "addresses": ["203.0.113.10"],
            "http": {"responded": True, "attempts": [
                {"scheme": "https", "status": 200, "final_url": "https://www.wattex.com/"},
            ]},
            "source": "candidate pattern", "sources": ["candidate pattern"],
        }],
        "wildcard_addresses": [], "rejected": [], "sources": {},
    }

    async def fake_mine(*args, **kwargs):
        return {
            "target": "wattex.com", "vantage": "production VPS",
            "observed_at": "2026-01-01T00:00:00Z",
            "resources": [{"url": "https://wattex.com/", "status": 200, "bytes": 10}],
            "references": [
                {"host": "www.wattex.com", "source_url": "https://wattex.com/",
                 "location": "a[href]", "kind": "url", "content_type": "html"},
                {"host": "api.wattex.com", "source_url": "https://wattex.com/",
                 "location": "script[src]", "kind": "url", "content_type": "html"},
            ],
            "hosts": ["www.wattex.com", "api.wattex.com"],
            "subdomain_hosts": ["www.wattex.com", "api.wattex.com"],
            "related_hosts": [],
            "host_evidence": {
                "www.wattex.com": [{"host": "www.wattex.com"}],
                "api.wattex.com": [{"host": "api.wattex.com"}],
            },
            "captive_portal": {"intercepted": False, "status": "NO INTERCEPTION SIGNAL"},
            "analytics": {}, "errors": [],
        }

    monkeypatch.setattr(integration.miner, "mine_target", fake_mine)
    monkeypatch.setattr(sd, "dns_lookup", lambda host, types=("A", "AAAA"): (["203.0.113.11"], None))

    async def probe(host):
        return {
            "ok": True, "responded": True, "scheme": "https", "status": 200,
            "attempts": [{"scheme": "https", "status": 200,
                          "final_url": "https://" + host + "/"}],
        }

    out = await integration.augment_discovery(
        result, overview={"host": "wattex.com", "ip": "203.0.113.10",
                          "cert_san": ["cert.wattex.com"]},
        probe=probe,
    )
    by_host = {item["host"]: item for item in out["candidates"]}
    assert by_host["www.wattex.com"]["status"] == "LIVE"
    assert by_host["api.wattex.com"]["status"] == "LIVE"
    assert by_host["cert.wattex.com"]["source"] == "certificate SAN"
    assert by_host["www.wattex.com"]["confidence"] >= 50
    assert out["response_intel"]["resources"][0]["url"] == "https://wattex.com/"
    assert out["relationships"]["edges"]
    assert out["network_evidence"]


@pytest.mark.asyncio
async def test_special_candidate_portal_page_is_not_verified(monkeypatch):
    monkeypatch.setattr(
        sd, "dns_lookup", lambda host, types=("A", "AAAA"): (["203.0.113.20"], None),
    )

    async def fetch(url, timeout=None, max_redirects=None, trace=None):
        if trace is not None:
            trace.append({"url": url, "status": 200, "location": None})
        return FakeResponse(
            200, "<form><input type='password'></form>",
            "http://login.wifi/login?dst=http%3A%2F%2Fispledger.com",
        ), [url], None

    evidence_row = await sd.verify_special_candidate("wattex.ispledger.com", fetch=fetch)
    assert evidence_row["verified"] is False
    assert evidence_row["portal_intercepted"] is True


def test_report_sections_expose_network_intelligence_without_secrets():
    payload = {
        "job_id": "SCAN-intel",
        "domain": "wattex.com",
        "status": "COMPLETED",
        "discovery": {
            "domain": "wattex.com",
            "registrable_domain": "wattex.com",
            "observed_at": "2026-01-01T00:00:00Z",
            "candidates": [{
                "host": "www.wattex.com", "status": "LIVE", "addresses": ["203.0.113.10"],
                "namespace": "PUBLICLY RESOLVABLE", "confidence": 82,
                "confidence_label": "STRONG",
                "evidence": [{
                    "host": "www.wattex.com",
                    "source_url": "https://wattex.com/?token=SECRET",
                    "location": "a[href]", "kind": "url", "content_type": "html",
                }],
                "http": {"responded": True, "attempts": [
                    {"scheme": "https", "status": 200, "final_url": "https://www.wattex.com/"},
                ]},
                "source": "response reference", "sources": ["response reference"],
            }],
            "response_intel": {
                "vantage": "production VPS", "observed_at": "2026-01-01T00:00:00Z",
                "resources": [{
                    "url": "https://wattex.com/prices.json?token=SECRET",
                    "status": 200, "bytes": 42, "content_type": "application/json",
                    "references": [],
                }],
                "references": [{"host": "api.wattex.com"}],
                "subdomain_hosts": ["api.wattex.com"], "related_hosts": [],
                "captive_portal": {"intercepted": False, "status": "NO INTERCEPTION SIGNAL"},
            },
            "relationships": {"edges": [{
                "source": "wattex.com", "relation": "references",
                "target": "api.wattex.com", "status": "CONFIRMED",
                "confidence": 0.8, "evidence": ["a[href]"],
            }]},
            "history": {"summary": ["NEW HOSTS: 1"], "new_hosts": ["api.wattex.com"]},
        },
    }
    overview = design.unstyle(discovery_view.network_intelligence_text(payload))
    resources = design.unstyle(discovery_view.network_intelligence_text(payload, "resources"))
    report = design.unstyle(discovery_view.full_report(payload))
    detail = design.unstyle(discovery_view.candidate_detail(payload, 1))
    for text in (overview, resources, report, detail):
        assert "SECRET" not in text
    assert "NETWORK INTELLIGENCE" in overview
    assert "RESPONSE RESOURCES" in resources
    assert "11. RESPONSE INTELLIGENCE" in report
    assert "RESPONSE EVIDENCE" in detail


def test_discovery_analytics_includes_embedded_host_counts():
    scans = [
        {"host": "api.example.com", "state": "HTTP_REACHABLE", "probed": True},
        {"host": "cdn.example.net", "state": "REDIRECTED_OFF_TARGET", "probed": True},
        {"host": "login.wifi", "state": "LOCAL_NAMESPACE", "probed": False},
    ]
    intel = {
        "resources": [], "references": [],
        "analytics": {
            "embedded_hosts": 3, "embedded_hosts_checked": 2,
            "embedded_hosts_local_only": 1,
        },
        "embedded_host_scans": scans,
    }
    result = analytics.discovery_analytics({}, intel)
    assert result["embedded_hosts"] == 3
    assert result["embedded_hosts_checked"] == 2
    assert result["embedded_hosts_local_only"] == 1

    legacy = analytics.discovery_analytics({"response_intel": {"embedded_host_scans": scans}})
    assert legacy["embedded_hosts"] == 3
    assert legacy["embedded_hosts_checked"] == 2
    assert legacy["embedded_hosts_local_only"] == 1

    payload = {"domain": "example.com", "discovery": {
        "domain": "example.com", "response_intel": intel,
        "analytics": result,
    }}
    text = design.unstyle(discovery_view.network_intelligence_text(payload)).upper()
    assert "EMBEDDED HOSTS CHECKED" in text
    assert "2/3" in text
    report = design.unstyle(discovery_view.full_report(payload)).upper()
    assert "EMBEDDED HOSTS CHECKED" in report
    assert "2/3" in report


def test_certificate_san_extraction_ignores_wildcards():
    assert hosts_from_san(["www.example.com", "*.example.com", "api.example.net"]) == [
        "www.example.com", "api.example.net",
    ]


@pytest.mark.asyncio
async def test_isp_ledger_provider_target_adds_service_seed_candidates(monkeypatch):
    async def no_crt(domain):
        return set()

    monkeypatch.setattr(sd, "crtsh_subdomains", no_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: set())
    monkeypatch.setattr(
        sd, "dns_lookup", lambda host, types=("A", "AAAA"): ([], "nxdomain"),
    )
    result = await sd.discover_subdomains(
        "ispledger.com", labels=[], include_related=False,
    )
    hosts = {item["host"] for item in result["candidates"]}
    assert {"register.ispledger.com", "vpn.ispledger.com", "sms.ispledger.com"} <= hosts
    # The .com discovery rule does not generate www.<submitted-target>.
    assert "www.ispledger.com" not in hosts


def test_host_report_includes_response_section_when_present():
    from bot.ui.host_report import section_definitions
    scan = {
        "host": "example.com",
        "response_intel": {
            "source_url": "https://example.com/",
            "resource_count": 1,
            "references": [{"host": "www.example.com", "location": "a[href]"}],
            "hosts": ["www.example.com"],
            "certificate_hosts": ["api.example.net"],
        },
    }
    sections = {item["key"]: item for item in section_definitions(scan, full=True)}
    assert "response" in sections
    assert sections["response"]["title"] == "RESPONSE INTELLIGENCE"


@pytest.mark.asyncio
async def test_spot_root_discovery_keeps_nxdomain_inconclusive(monkeypatch):
    async def no_crt(domain):
        return set()

    monkeypatch.setattr(sd, "crtsh_subdomains", no_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: set())
    monkeypatch.setattr(
        sd, "dns_lookup", lambda host, types=("A", "AAAA"): ([], "nxdomain"),
    )
    result = await sd.discover_subdomains("knet.spot", labels=["www"], include_related=False)
    candidate = next(item for item in result["candidates"] if item["host"] == "www.knet.spot")
    assert candidate["status"] == "UNVERIFIED"
    assert candidate["namespace"] == "LOCAL / NON-PUBLIC"
    assert discovery_view.candidate_category(candidate) == discovery_view.INCONCLUSIVE


@pytest.mark.asyncio
async def test_network_intelligence_callback_opens_the_section():
    from bot.handlers import discover_ops
    from bot.scan_cache import store_scan

    payload = {
        "job_id": "SCAN-intel-action", "domain": "wattex.com", "status": "COMPLETED",
        "discovery": {
            "domain": "wattex.com", "registrable_domain": "wattex.com",
            "candidates": [], "response_intel": {
                "vantage": "production VPS",
                "resources": [{
                    "url": "https://wattex.com/prices.json", "status": 200,
                    "bytes": 12, "content_type": "application/json",
                    "references": [],
                }],
                "references": [], "subdomain_hosts": [], "related_hosts": [],
                "captive_portal": {"intercepted": False,
                                   "status": "NO INTERCEPTION SIGNAL"},
            },
        },
    }
    store_scan("SCAN-intel-action", "DISCOVERY", payload, user_id=1001,
               summary="", report_text="")

    class Message:
        def __init__(self):
            self.sent = []
            self.message_id = 1

        async def reply_text(self, text, **kwargs):
            self.sent.append((text, kwargs))
            return self

    class Query:
        def __init__(self):
            self.from_user = type("User", (), {"id": 1001, "username": "tester"})()
            self.message = Message()

    q = Query()
    await discover_ops.handle_discovery_callback(
        q, None, 1001, "dscan:SCAN-intel-action:intel:resources",
    )
    text, kwargs = q.message.sent[-1]
    callbacks = [
        button.callback_data
        for row in kwargs["reply_markup"].inline_keyboard for button in row
    ]
    assert "RESPONSE RESOURCES" in design.unstyle(text)
    assert "dscan:SCAN-intel-action:intel:relationships" in callbacks


@pytest.mark.asyncio
async def test_network_evidence_tables_accept_observations_and_links():
    from database.db import get_db

    db = await get_db()
    await db.insert("network_evidence", {
        "evidence_id": "ev-test", "session_id": "SCAN-test", "target": "example.com",
        "kind": "host_reference", "value": "api.example.com",
        "source": "response content", "location": "a[href]",
        "status": "CONFIRMED", "confidence": 0.7,
        "observed_at": "2026-01-01T00:00:00Z", "detail": "test",
    })
    await db.insert("infrastructure_links", {
        "link_id": "rel-test", "session_id": "SCAN-test",
        "source_entity": "example.com", "relation": "references",
        "target_entity": "api.example.com", "evidence": "a[href]",
        "confidence": 0.8, "status": "CONFIRMED",
        "observed_at": "2026-01-01T00:00:00Z",
    })
    evidence_row = await db.fetchone(
        "SELECT * FROM network_evidence WHERE evidence_id='ev-test'"
    )
    link_row = await db.fetchone(
        "SELECT * FROM infrastructure_links WHERE link_id='rel-test'"
    )
    assert evidence_row["value"] == "api.example.com"
    assert link_row["relation"] == "references"


@pytest.mark.asyncio
async def test_run_discovery_calls_response_augmentation_and_stores_evidence(monkeypatch):
    from bot.handlers import discover_ops
    from database.db import get_db

    async def allowed(uid):
        return True, None

    async def not_locked():
        return False

    async def allowed_scan(uid):
        return True, None

    async def rate_ok(uid, action):
        return True

    async def fake_scan(target, mode="auto", options=None, job_id=None, progress=None):
        return {
            "host": target, "target": target, "status": "SUCCESS", "job_id": job_id,
            "ip": "203.0.113.10",
            "dns": {"A": {"values": ["203.0.113.10"]}},
            "http": {"https_status": 200, "body_snippet": "<a href='https://shop.wattex.com'>x</a>"},
        }

    async def fake_discover(host, page_hosts=None, cancel_check=None, progress=None):
        return {
            "domain": host, "registrable_domain": host,
            "candidates": [{
                "host": "www." + host, "status": "LIVE",
                "addresses": ["203.0.113.10"],
                "http": {"responded": True, "attempts": [
                    {"scheme": "https", "status": 200,
                     "final_url": "https://www." + host + "/"},
                ]},
                "source": "candidate pattern", "sources": ["candidate pattern"],
            }],
            "confirmed": ["www." + host], "priority": [], "unverified": [],
            "unresolved": [], "unavailable": [], "rejected": [],
            "special_candidates": [], "sources": {}, "cancelled": False,
            "counts": {"candidates": 1, "priority": 0, "verified": 1,
                       "unverified": 0, "failed": 0, "rejected": 0},
        }

    async def fake_recursive(*args, **kwargs):
        return {"hosts": {}, "by_depth": {}, "total": 0}

    async def fake_probe(result, probe, limit=20, cancel_check=None):
        return result

    async def fake_augment(result, **kwargs):
        result["response_intel"] = {
            "vantage": "production VPS", "resources": [],
            "references": [], "subdomain_hosts": [], "related_hosts": [],
            "captive_portal": {"intercepted": False, "status": "NOT TESTED"},
        }
        result["relationships"] = {"edges": []}
        result["analytics"] = {"resources_fetched": 0}
        result["network_evidence"] = [{
            "evidence_id": "ev-handler", "kind": "response_resource",
            "value": "https://wattex.com/", "source": "pinned HTTP request",
            "location": "https://wattex.com/", "status": "CONFIRMED",
            "confidence": 0.9, "observed_at": "2026-01-01T00:00:00Z",
            "detail": "HTTP 200",
        }]
        return result

    monkeypatch.setattr(discover_ops, "check_user_access", allowed)
    monkeypatch.setattr(discover_ops, "is_lockdown_active", not_locked)
    monkeypatch.setattr(discover_ops, "check_scan_access", allowed_scan)
    monkeypatch.setattr(discover_ops, "rate_limit_check", rate_ok)
    monkeypatch.setattr("scanner.host_scanner.host_scanner.scan_host", fake_scan)
    monkeypatch.setattr(discover_ops, "discover_subdomains", fake_discover)
    monkeypatch.setattr(discover_ops, "recursive_discover", fake_recursive)
    monkeypatch.setattr(discover_ops, "probe_candidates", fake_probe)
    monkeypatch.setattr(discover_ops, "augment_discovery", fake_augment)

    class Message:
        def __init__(self):
            self.replies = []
            self.edits = []

        async def reply_text(self, text, **kwargs):
            self.replies.append((text, kwargs))
            return self

        async def edit_text(self, text, **kwargs):
            self.edits.append((text, kwargs))
            return self

        async def reply_document(self, document, filename):
            self.replies.append((filename, document))

    class Update:
        def __init__(self):
            self.effective_user = type("User", (), {"id": 1001, "username": "tester"})()
            self.effective_message = Message()
            self.message = self.effective_message

    update = Update()
    context = type("Context", (), {"user_data": {}, "args": []})()
    await discover_ops.run_discovery(update, context, "wattex.com")

    db = await get_db()
    row = await db.fetchone(
        "SELECT result_json FROM scan_jobs WHERE scan_type='DISCOVERY' "
        "ORDER BY id DESC LIMIT 1"
    )
    assert row and "response_intel" in (row.get("result_json") or "")
    evidence = await db.fetchone(
        "SELECT * FROM network_evidence WHERE evidence_id='ev-handler'"
    )
    assert evidence is not None
    assert evidence["value"] == "https://wattex.com/"
    shown = " ".join(design.unstyle(text) for text, _kw in update.message.edits)
    assert "SUBDOMAIN DISCOVERY" in shown


def test_relative_references_resolve_without_turning_attributes_into_hosts():
    refs = extract_references(
        '<a href="prices.json">prices</a><div data-token="SECRET"></div>',
        base_url="https://wattex.com/docs/", content_type="text/html",
    )
    assert refs[0]["url"] == "https://wattex.com/docs/prices.json"
    assert refs[0]["location"] == "a[href]"
    assert all("SECRET" not in (item.get("value") or "") for item in refs)
