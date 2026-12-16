"""Priority candidate discovery and the ISP Ledger investigation finding."""
import pytest

from discovery.subdomain_discovery import subdomain_discovery as sd
from bot.ui.subdomain_view import isp_ledger_alert


def _hosts(items):
    return [item["host"] for item in items]


# --- .co.ke priority candidates --------------------------------------------------

def test_co_ke_candidates_use_the_registrable_root_first():
    items = sd.priority_candidates("login.skytrix.co.ke")
    assert _hosts(items)[:2] == ["www.skytrix.co.ke", "captive.skytrix.co.ke"]
    assert all(item["kind"] == "priority" for item in items)
    # The complete submitted hostname is never treated as the root domain.
    assert not any(item["host"].startswith("login.skytrix.co.ke.") for item in items)
    assert "login.skytrix.co.ke" not in _hosts(items)


def test_co_ke_root_target_still_gets_all_priority_hosts():
    assert _hosts(sd.priority_candidates("skytrix.co.ke")) == [
        "www.skytrix.co.ke",
        "login.skytrix.co.ke",
        "captive.skytrix.co.ke",
    ]


# --- .com priority candidates ----------------------------------------------------

def test_com_candidates_always_include_the_isp_ledger_service():
    items = sd.priority_candidates("wattex.com")
    # The .com discovery rule does not generate www.<submitted-target>.
    assert _hosts(items) == ["wattex.ispledger.com"]
    special = [item for item in items if item["special"]]
    assert [item["host"] for item in special] == ["wattex.ispledger.com"]
    assert items[0]["kind"] == "isp_ledger"


def test_com_discovery_does_not_generate_www_submitted_target():
    candidates = sd.candidate_hostnames("wattex.com")
    assert "www.wattex.com" not in candidates
    assert not any(item["host"] == "www.wattex.com"
                   for item in sd.priority_candidates("wattex.com"))
    # The agreed .co.ke www candidate is not affected.
    assert "www.skytrix.co.ke" in sd.candidate_hostnames("skytrix.co.ke")


def test_every_com_host_gets_the_candidate_without_a_known_association():
    for target in ("login.wattex.com", "api.random-brand.com", "WWW.Mixed-Case.COM"):
        assert "ispledger.com" in sd.priority_candidates(target)[0]["host"]
    assert sd.isp_ledger_candidate("login.random-brand.com") == "random-brand.ispledger.com"
    assert sd.isp_ledger_candidate("wattex.co.ke") is None
    assert sd.isp_ledger_candidate("wattex.example") is None


def test_isp_ledger_names_are_not_nested_into_themselves():
    for target in ("ispledger.com", "login.ispledger.com"):
        assert sd.isp_ledger_candidate(target) is None
        assert "ispledger.ispledger.com" not in _hosts(sd.priority_candidates(target))
    assert _hosts(sd.priority_candidates("ispledger.com")) == []


def test_priority_candidates_are_deduplicated_and_skip_the_target():
    hosts = _hosts(sd.priority_candidates("www.wattex.com"))
    assert "www.wattex.com" not in hosts
    assert len(hosts) == len(set(hosts))
    assert "wattex.ispledger.com" in hosts


# --- Scanner discovery ------------------------------------------------------------

@pytest.mark.asyncio
async def test_scanner_discovery_keeps_the_special_candidate_out_of_results(monkeypatch):
    monkeypatch.setattr(
        sd, "dns_lookup", lambda host, types=("A", "AAAA"): (["203.0.113.10"], None),
    )

    async def probe(host):
        return True

    result = await sd.discover_working_subdomains(
        "wattex.com", labels=["api"], probe=probe,
    )
    hosts = _hosts(result["candidates"])
    assert "wattex.ispledger.com" not in hosts
    assert "www.wattex.com" not in hosts
    assert "api.wattex.com" in hosts
    assert result["special_candidates"] == ["wattex.ispledger.com"]


@pytest.mark.asyncio
async def test_wide_discovery_keeps_the_special_candidate_out_of_results(monkeypatch):
    async def fake_crt(domain):
        return {"wattex.ispledger.com", "www.wattex.com"}

    monkeypatch.setattr(sd, "crtsh_subdomains", fake_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: set())
    monkeypatch.setattr(
        sd, "dns_lookup", lambda host, types=("A", "AAAA"): (["203.0.113.10"], None),
    )

    result = await sd.discover_subdomains("wattex.com", related_domains=["ispledger.com"])
    assert "wattex.ispledger.com" not in _hosts(result["candidates"])
    assert {"host": "wattex.ispledger.com", "source": "discovery source"} in result["special_candidates"]


# --- Special verification ---------------------------------------------------------

class Response:
    def __init__(self, status):
        self.status_code = status


def fake_fetch(mapping, calls=None):
    """One fake pinned fetch: mapping url -> (status, chain, error, trace)."""
    async def fetch(url, timeout=None, max_redirects=None, trace=None):
        if calls is not None:
            calls.append(url)
        status, chain, error, hops = mapping.get(url, (None, [url], "not_mocked", []))
        if trace is not None:
            trace.extend(hops)
        return (Response(status) if status is not None else None), chain, error
    return fetch


@pytest.mark.asyncio
async def test_special_candidate_is_verified_only_on_a_final_200(monkeypatch):
    monkeypatch.setattr(
        sd, "dns_lookup", lambda host, types=("A", "AAAA"): (["203.0.113.20"], None),
    )
    calls = []
    fetch = fake_fetch({
        "https://wattex.ispledger.com": (
            200,
            ["https://wattex.ispledger.com/"],
            None,
            [
                {"url": "https://wattex.ispledger.com", "status": 301,
                 "location": "https://wattex.ispledger.com/"},
                {"url": "https://wattex.ispledger.com/", "status": 200, "location": None},
            ],
        ),
    }, calls)

    evidence = await sd.verify_special_candidate("wattex.ispledger.com", fetch=fetch)

    assert evidence["verified"] is True
    assert evidence["http_status"] == 200
    assert evidence["verified_via"] == "https"
    assert evidence["dns"] == ["203.0.113.20"]
    assert len(evidence["redirects"]) == 2
    assert calls == ["https://wattex.ispledger.com"]


@pytest.mark.asyncio
async def test_special_candidate_without_http_200_is_not_verified(monkeypatch):
    monkeypatch.setattr(
        sd, "dns_lookup", lambda host, types=("A", "AAAA"): (["203.0.113.20"], None),
    )
    calls = []
    fetch = fake_fetch({
        "https://wattex.ispledger.com": (403, ["https://wattex.ispledger.com"], None, []),
        "http://wattex.ispledger.com": (500, ["http://wattex.ispledger.com"], None, []),
    }, calls)

    evidence = await sd.verify_special_candidate("wattex.ispledger.com", fetch=fetch)

    assert evidence["verified"] is False
    assert len(calls) == 2
    assert isp_ledger_alert(evidence) is None


@pytest.mark.asyncio
async def test_special_candidate_without_dns_is_not_requested(monkeypatch):
    monkeypatch.setattr(
        sd, "dns_lookup", lambda host, types=("A", "AAAA"): ([], "nxdomain"),
    )
    calls = []
    evidence = await sd.verify_special_candidate(
        "wattex.ispledger.com", fetch=fake_fetch({}, calls),
    )
    assert evidence["verified"] is False
    assert calls == []
    assert "no DNS record" in evidence["reason"]


@pytest.mark.asyncio
async def test_special_candidate_connection_failure_is_not_verified(monkeypatch):
    monkeypatch.setattr(
        sd, "dns_lookup", lambda host, types=("A", "AAAA"): (["203.0.113.20"], None),
    )
    calls = []
    fetch = fake_fetch({
        "https://wattex.ispledger.com": (None, ["https://wattex.ispledger.com"], "connect_failed: refused", []),
        "http://wattex.ispledger.com": (None, ["http://wattex.ispledger.com"], "connect_failed: refused", []),
    }, calls)
    evidence = await sd.verify_special_candidate("wattex.ispledger.com", fetch=fetch)
    assert evidence["verified"] is False
    assert "request failed" in evidence["reason"]
    assert isp_ledger_alert(evidence) is None


# --- The separate alert -----------------------------------------------------------

def test_verified_finding_produces_the_agreed_alert_once():
    text = isp_ledger_alert({"verified": True, "host": "wattex.ispledger.com"})
    assert "ADDITIONAL HOST FINDING" in text
    assert "An additional related service was identified during your scan." in text
    assert "A successful HTTP response was detected." in text
    assert "Further investigation is recommended." in text
    # The candidate is internal evidence, not part of the user alert.
    assert "wattex.ispledger.com" not in text


def test_unverified_findings_never_alert():
    assert isp_ledger_alert(None) is None
    assert isp_ledger_alert({}) is None
    assert isp_ledger_alert({"verified": False, "reason": "final HTTP status 500"}) is None


# --- Scan wiring ------------------------------------------------------------------

def _stub_scan_network(monkeypatch, hs):
    monkeypatch.setattr(
        hs, "dns_full",
        lambda host: {"A": {"values": ["93.184.216.34"]}, "AAAA": {"values": []}},
    )

    async def fake_http(host, target, url):
        return {
            "http_status": 200, "https_status": 200,
            "final_url": "https://wattex.com/", "headers": {"server": "nginx"},
            "server_header": "nginx", "errors": [],
        }

    async def fake_ip(ip):
        return {"ip": ip, "country": "US", "isp": "Test", "org": "Test", "asn": "AS1 Test"}

    async def fake_rdap(ip):
        return {}

    async def fake_registration(host):
        return {"status": "REGISTERED (RDAP)"}

    monkeypatch.setattr(hs, "http_analyze", fake_http)
    monkeypatch.setattr(hs, "ip_lookup_basic", fake_ip)
    monkeypatch.setattr(hs, "rdap_lookup", fake_rdap)
    monkeypatch.setattr(hs, "domain_registration", fake_registration)


@pytest.mark.asyncio
async def test_scan_host_checks_the_com_candidate_without_subdomain_discovery(monkeypatch):
    import scanner.host_scanner.host_scanner as hs

    _stub_scan_network(monkeypatch, hs)
    checked = []

    async def fake_lookup(candidate):
        checked.append(candidate)
        return {"host": candidate, "verified": True, "http_status": 200}

    monkeypatch.setattr(hs, "_isp_ledger_lookup", fake_lookup)

    scan = await hs.scan_host("wattex.com", options={})

    assert checked == ["wattex.ispledger.com"]
    assert scan["isp_ledger"]["verified"] is True
    assert "wattex.ispledger.com" not in str(scan.get("subdomains"))


@pytest.mark.asyncio
async def test_non_com_targets_do_not_run_the_isp_ledger_check(monkeypatch):
    import scanner.host_scanner.host_scanner as hs

    _stub_scan_network(monkeypatch, hs)
    checked = []

    async def fake_lookup(candidate):
        checked.append(candidate)
        return {"host": candidate, "verified": True, "http_status": 200}

    monkeypatch.setattr(hs, "_isp_ledger_lookup", fake_lookup)

    scan = await hs.scan_host("wattex.example", options={})

    assert checked == []
    assert "isp_ledger" not in scan


# --- The finding in the report ----------------------------------------------------

def _verified_finding():
    return {
        "host": "wattex.ispledger.com",
        "verified": True,
        "http_status": 200,
        "verified_via": "https",
        "final_url": "https://wattex.ispledger.com/index.php?_route=login",
        "redirects": [
            {"url": "https://wattex.ispledger.com", "status": 302,
             "location": "https://wattex.ispledger.com/index.php?_route=login"},
            {"url": "https://wattex.ispledger.com/index.php?_route=login",
             "status": 200, "location": None},
        ],
    }


def test_finding_counts_redirects_not_every_response():
    from scanner.host_scanner.host_scanner import format_host_report

    from bot.ui import design
    report = design.unstyle(format_host_report({"isp_ledger": _verified_finding()}))
    # The trace holds one 302 and the final 200: one redirect, not two.
    assert "REDIRECT HOPS: 1" in report


def test_detailed_view_shows_the_finding_with_the_real_hop_count():
    from bot.handlers import scan_nav
    from bot.ui import design

    text = design.unstyle(scan_nav.section_text({"isp_ledger": _verified_finding()}, "related"))
    assert "INVESTIGATION FINDING" in text
    assert "REDIRECT HOPS: 1" in text
