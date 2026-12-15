"""Hotspot provider (.spot/.wifi) investigations and report integration."""
import pytest

from bot.ui import discovery_view
from bot.ui import host_report
from discovery.response_intel import graph, hotspot, miner, namespace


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


def provider_payload():
    return {
        "provider": "WISPMAN",
        "target": "knet.spot",
        "namespace": namespace.LOCAL,
        "domains": [
            {
                "host": "wispman.africa",
                "url": "https://wispman.africa/",
                "final_url": "https://wispman.africa/index.php?_route=login",
                "status": 200,
                "reachable": True,
                "title": "WISPMAN - Member Panel",
                "server": "Apache",
                "relation": hotspot.NO_CORRELATION,
            },
            {
                "host": "wispman.net",
                "url": "https://wispman.net/",
                "final_url": "https://wispman.net/",
                "status": 200,
                "reachable": True,
                "title": "WISPMAN - ISP Management Platform",
                "server": "nginx",
                "signals": ["hotspot"],
                "relation": hotspot.PLATFORM_SIGNAL,
            },
            {
                "host": "wispman.co.ke",
                "url": "https://wispman.co.ke/",
                "final_url": "https://wispman.co.ke/",
                "status": None,
                "reachable": False,
                "error": "connect_failed",
                "relation": hotspot.NO_RESPONSE,
            },
        ],
        "tested": 3,
        "reachable": 2,
        "correlated": False,
        "status": "PROVIDERS REACHABLE · CORRELATION UNCONFIRMED",
        "note": "No page referenced this target.",
        "observed_at": "2026-12-14T00:00:00Z",
    }


def test_hotspot_targets_are_local_namespaces_only():
    assert hotspot.is_hotspot_target("knet.spot")
    assert hotspot.is_hotspot_target("login.wifi")
    assert not hotspot.is_hotspot_target("example.com")
    assert hotspot.is_hotspot_target("KNET.SPOT.")


@pytest.mark.asyncio
async def test_wispman_domains_are_tested_with_real_http_evidence():
    mapping = {
        "https://wispman.africa/": (
            200, "<title>WISPMAN - Member Panel</title>hotspot billing",
            "https://wispman.africa/", {"content-type": "text/html", "server": "Apache"},
        ),
        "https://wispman.net/": (
            200, "<title>WISPMAN - ISP Management Platform</title>hotspot management",
            "https://wispman.net/", {"content-type": "text/html", "server": "nginx"},
        ),
        "https://wispman.co.ke/": (
            200, "<title>WISPMAN - Member Panel</title>",
            "https://wispman.co.ke/", {"content-type": "text/html", "server": "Apache"},
        ),
    }
    result = await hotspot.investigate("knet.spot", fetch=fake_fetch(mapping))
    assert result["provider"] == "WISPMAN"
    assert result["tested"] == 3
    assert result["reachable"] == 3
    assert result["correlated"] is False
    assert result["status"] == "PROVIDERS REACHABLE · CORRELATION UNCONFIRMED"
    assert {item["host"] for item in result["domains"]} == {
        "wispman.africa", "wispman.net", "wispman.co.ke",
    }
    assert all(item["title"].startswith("WISPMAN") for item in result["domains"])
    assert any("hotspot" in item["signals"] for item in result["domains"])


@pytest.mark.asyncio
async def test_provider_reference_to_target_is_recorded_as_correlation():
    mapping = {
        "https://wispman.africa/": (
            200, "<title>WISPMAN</title>Manage knet.spot hotspot",
            "https://wispman.africa/", {"content-type": "text/html"},
        ),
        "https://wispman.net/": (
            200, "<title>WISPMAN</title>",
            "https://wispman.net/", {"content-type": "text/html"},
        ),
        "https://wispman.co.ke/": (
            200, "<title>WISPMAN</title>",
            "https://wispman.co.ke/", {"content-type": "text/html"},
        ),
    }
    result = await hotspot.investigate("knet.spot", fetch=fake_fetch(mapping))
    assert result["correlated"] is True
    assert result["status"] == "CORRELATED WITH TARGET"
    assert any(
        item["relation"] == hotspot.REFERENCES_TARGET for item in result["domains"]
    )


@pytest.mark.asyncio
async def test_public_target_skips_provider_investigation():
    result = await hotspot.investigate("example.com")
    assert result == {}


def test_local_namespace_dns_is_not_reported_as_nonexistent():
    scan = {
        "host": "knet.spot",
        "namespace": namespace.LOCAL,
        "namespace_note": "Custom or local namespace; public DNS cannot confirm it.",
        "dns": {
            "A": {"values": [], "error": "NXDOMAIN"},
            "AAAA": {"values": [], "error": "NXDOMAIN"},
            "CNAME": {"values": [], "error": "NXDOMAIN"},
            "MX": {"values": [], "error": "NXDOMAIN"},
            "NS": {"values": [], "error": "NXDOMAIN"},
            "TXT": {"values": [], "error": "NXDOMAIN"},
            "SOA": {"values": [], "error": "NXDOMAIN"},
            "CAA": {"values": [], "error": "NXDOMAIN"},
        },
    }
    rows, _ok = host_report.dns_rows(scan)
    text = host_report.render_section({
        "key": "dns", "emoji": "", "title": "DNS", "rows": rows, "available": True,
    })
    assert "does not exist" not in text
    assert "LOCAL / NON-PUBLIC" in text
    assert "not resolvable from the production VPS" in text


def test_hotspot_provider_section_renders_real_provider_domains():
    scan = {
        "host": "knet.spot",
        "namespace": namespace.LOCAL,
        "provider_intel": provider_payload(),
    }
    sections = {item["key"]: item for item in host_report.section_definitions(scan)}
    assert "hotspot" in sections
    assert sections["hotspot"]["title"] == "HOTSPOT PROVIDER INTELLIGENCE"
    text = host_report.render_section(sections["hotspot"])
    assert "wispman.africa" in text
    assert "wispman.net" in text
    assert "wispman.co.ke" in text
    assert "2/3 answered" in text
    assert "CORRELATION UNCONFIRMED" in text


def test_discovery_dashboard_and_network_view_show_the_provider():
    payload = {
        "job_id": "SCAN-provider",
        "domain": "knet.spot",
        "status": "COMPLETED",
        "discovery": {
            "domain": "knet.spot",
            "registrable_domain": "knet.spot",
            "candidates": [],
            "response_intel": {
                "provider_intel": provider_payload(),
                "captive_portal": {"intercepted": False, "status": "NOT TESTED"},
                "resources": [],
                "references": [],
            },
        },
    }
    dashboard = discovery_view.dashboard(payload)
    assert "HOTSPOT PROVIDER" in dashboard
    assert "WISPMAN · 2/3 answered" in dashboard
    network = discovery_view.network_intelligence_text(payload, "provider")
    assert "WISPMAN" in network
    assert "wispman.africa" in network
    assert "CORRELATION UNCONFIRMED" in network
    report = discovery_view.full_report(payload)
    assert "wispman.africa" in report
    assert "WISPMAN" in report


def test_provider_candidates_are_infrastructure_edges():
    payload = {
        "domain": "knet.spot",
        "candidates": [],
        "response_intel": {"provider_intel": provider_payload()},
    }
    relationships = graph.build_relationships(payload)
    relations = {edge["relation"] for edge in relationships["edges"]}
    assert "hotspot_provider_candidate" in relations


@pytest.mark.asyncio
async def test_spot_host_scan_keeps_namespace_and_provider_evidence(monkeypatch):
    from scanner.host_scanner import host_scanner

    async def fake_dns(host, _cancel):
        return {
            "A": {"values": [], "error": "NXDOMAIN"},
            "AAAA": {"values": [], "error": "NXDOMAIN"},
            "CNAME": {"values": [], "error": "NXDOMAIN"},
            "resolved": False,
        }

    async def fake_http(host, target, url):
        return {
            "http_status": None, "https_status": None,
            "errors": ["blocked_destination"], "headers": {},
        }

    async def fake_registration(host):
        return None

    async def fake_provider(host):
        return provider_payload()

    monkeypatch.setattr(host_scanner, "_dns_lookup", fake_dns)
    monkeypatch.setattr(host_scanner, "_http_lookup", fake_http)
    monkeypatch.setattr(host_scanner, "_registration_lookup", fake_registration)
    monkeypatch.setattr(host_scanner, "_provider_lookup", fake_provider)
    monkeypatch.setattr(
        host_scanner.socket, "gethostbyname",
        lambda _host: (_ for _ in ()).throw(OSError("nxdomain")),
    )

    scan = await host_scanner.scan_host("knet.spot")
    assert scan["namespace"] == namespace.LOCAL
    assert scan["provider_intel"]["provider"] == "WISPMAN"
    report = host_scanner.format_host_report(scan)
    assert "WISPMAN" in report
    assert "wispman.africa" in report
    assert "does not exist" not in report


def test_discovery_overview_names_the_wispman_provider_domains():
    scan = {
        "host": "knet.spot",
        "namespace": namespace.LOCAL,
        "namespace_note": "Custom or local namespace; public DNS cannot confirm it.",
        "provider_intel": provider_payload(),
    }
    text = host_report.discovery_overview_text(scan)
    assert "LOCAL / NON-PUBLIC" in text
    assert "WISPMAN" in text
    assert "wispman.africa" in text
    assert "wispman.net" in text
    assert "wispman.co.ke" in text
    assert "does not exist" not in text


def test_provider_sections_are_allowed_by_the_callback_routers():
    from bot.handlers import callbacks, discover_ops

    assert "hotspot" in callbacks.ALLOWED_SCAN_SECTIONS
    assert "provider" in discover_ops.DISCOVERY_INTEL_SECTIONS


def test_hotspot_submenu_renders_the_same_provider_evidence():
    from bot.handlers.scan_nav import section_text

    scan = {
        "host": "knet.spot",
        "namespace": namespace.LOCAL,
        "provider_intel": provider_payload(),
    }
    text = section_text(scan, "hotspot")
    assert "wispman.africa" in text
    assert "wispman.net" in text
    assert "2/3 answered" in text


@pytest.mark.asyncio
async def test_generic_portal_label_does_not_claim_target_correlation():
    mapping = {
        "https://wispman.africa/": (
            200, "<title>WISPMAN - Member Panel</title>",
            "https://wispman.africa/index.php?_route=login",
            {"content-type": "text/html"},
        ),
        "https://wispman.net/": (
            200, "<title>WISPMAN - ISP Management Platform</title>hotspot",
            "https://wispman.net/", {"content-type": "text/html"},
        ),
        "https://wispman.co.ke/": (
            200, "<title>WISPMAN - Member Panel</title>",
            "https://wispman.co.ke/index.php?_route=login",
            {"content-type": "text/html"},
        ),
    }
    result = await hotspot.investigate(
        "login.skytrix.spot", fetch=fake_fetch(mapping),
    )
    assert result["correlated"] is False
    assert all(
        item["relation"] != hotspot.REFERENCES_TARGET
        for item in result["domains"]
    )
    assert result["status"] == "PROVIDERS REACHABLE · CORRELATION UNCONFIRMED"


@pytest.mark.asyncio
async def test_full_target_reference_is_still_correlation():
    mapping = {
        "https://wispman.africa/": (
            200, "<title>WISPMAN</title>Manage knet.spot here",
            "https://wispman.africa/", {"content-type": "text/html"},
        ),
        "https://wispman.net/": (
            200, "<title>WISPMAN</title>",
            "https://wispman.net/", {"content-type": "text/html"},
        ),
        "https://wispman.co.ke/": (
            200, "<title>WISPMAN</title>",
            "https://wispman.co.ke/", {"content-type": "text/html"},
        ),
    }
    result = await hotspot.investigate("knet.spot", fetch=fake_fetch(mapping))
    assert result["correlated"] is True
    assert result["status"] == "CORRELATED WITH TARGET"
