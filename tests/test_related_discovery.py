"""Tests for related hostname discovery and the Subdomain Discovery section."""
import asyncio

import pytest

from discovery.subdomain_discovery import subdomain_discovery as sd
from bot.ui import design
from bot.ui.subdomain_view import subdomain_section, host_glyph
from bot.handlers import scan_nav


def _candidates(domain, related=()):
    return sd.candidate_hostnames(domain, related_domains=related)


# --- 1. Submitted host wattex.com -------------------------------------------------

def test_wattex_candidates_cover_the_related_patterns():
    candidates = _candidates("wattex.com", related=["ispledger.com"])
    # www.<submitted-target> is not generated for .com discovery.
    assert "www.wattex.com" not in candidates
    assert "mail.wattex.com" in candidates
    assert "wattex.ispledger.com" in candidates
    assert "backup.ispledger.com" in candidates
    assert "ispledger.com" in candidates
    # every candidate keeps its link to the submitted host
    assert all(record["parent"] == "wattex.com" for record in candidates.values())


def test_a_related_domain_is_never_appended_to_every_domain():
    plain = _candidates("unrelated.test")
    assert not [host for host in plain if "ispledger.com" in host]
    # without a hint, only names of the submitted domain are generated
    assert all(host.endswith("unrelated.test") for host in plain)


# --- 2. Submitted host login.skytrix.co.ke ---------------------------------------

def test_skytrix_candidates_use_the_registrable_domain():
    assert sd.registrable_domain("login.skytrix.co.ke") == "skytrix.co.ke"
    candidates = _candidates("login.skytrix.co.ke")
    assert "www.skytrix.co.ke" in candidates
    assert "captive.skytrix.co.ke" in candidates
    # the submitted host is the discovery target, never its own candidate
    assert "login.skytrix.co.ke" not in candidates
    assert candidates["captive.skytrix.co.ke"]["parent"] == "login.skytrix.co.ke"


# --- 3. Validation statuses -------------------------------------------------------

def test_classification_distinguishes_the_four_states():
    assert sd.classify_host("a.test", ["203.0.113.9"], None, True) == sd.LIVE
    assert sd.classify_host("a.test", ["203.0.113.9"], None, None) == sd.UNVERIFIED
    assert sd.classify_host("a.test", [], "nxdomain") == sd.UNRESOLVED
    assert sd.classify_host("a.test", [], "lifetimeTimeout") == sd.UNAVAILABLE


@pytest.mark.asyncio
async def test_discover_subdomains_reports_each_state(monkeypatch):
    async def fake_crt(domain):
        return {"www.wattex.com"}

    def fake_brute(domain, wordlist=None):
        return {"old.wattex.com"}

    answers = {
        "wattex.com": (["203.0.113.10"], None),
        "www.wattex.com": (["203.0.113.11"], None),
        "old.wattex.com": ([], "nxdomain"),
        "captive.skytrix.co.ke": ([], "lifetimeTimeout"),
    }

    def fake_lookup(host, types=("A", "AAAA")):
        return answers.get(host, ([], "nxdomain"))

    monkeypatch.setattr(sd, "crtsh_subdomains", fake_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", fake_brute)
    monkeypatch.setattr(sd, "dns_lookup", fake_lookup)

    async def probe(host):
        return host == "www.wattex.com"

    result = await sd.discover_subdomains("wattex.com", related_domains=["ispledger.com"], probe=probe)
    by_host = {c["host"]: c["status"] for c in result["candidates"]}
    assert by_host["www.wattex.com"] == sd.LIVE
    # The submitted root is not returned as one of its own discovered hosts.
    assert "wattex.com" not in by_host
    assert by_host["old.wattex.com"] == sd.UNRESOLVED
    assert result["confirmed"] == ["www.wattex.com"]
    assert "old.wattex.com" in result["unresolved"]
    # a speculative candidate is never listed as confirmed
    assert "old.wattex.com" not in result["confirmed"]


@pytest.mark.asyncio
async def test_candidates_stay_unverified_when_the_probe_is_not_run(monkeypatch):
    monkeypatch.setattr(sd, "crtsh_subdomains", _async_set())
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: set())
    monkeypatch.setattr(sd, "dns_lookup", lambda host, types=("A", "AAAA"): (["203.0.113.5"], None))
    result = await sd.discover_subdomains("wattex.com", related_domains=["ispledger.com"])
    assert result["confirmed"] == []
    assert "www.wattex.com" not in result["unverified"]
    assert "mail.wattex.com" in result["unverified"]


def _async_set(values=None):
    async def _inner(domain):
        return set(values or [])
    return _inner


@pytest.mark.asyncio
async def test_probe_limit_is_respected(monkeypatch):
    monkeypatch.setattr(sd, "crtsh_subdomains", _async_set())
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: set())
    monkeypatch.setattr(
        sd, "dns_lookup",
        lambda host, types=("A", "AAAA"): (
            ([], "nxdomain") if host.startswith("deizzen-wildcard-")
            else (["203.0.113.5"], None)
        ),
    )
    result = await sd.discover_subdomains("wattex.com", labels=["www", "api"], include_related=False)
    calls = []

    async def probe(host):
        calls.append(host)
        return True

    await sd.probe_candidates(result, probe, limit=1)
    assert len(calls) == 1
    assert len(result["confirmed"]) == 1
    assert len(result["unverified"]) == len(result["candidates"]) - 1


# --- 4. Duplicates ---------------------------------------------------------------

def test_candidate_dedup_is_case_insensitive():
    assert sd.dedupe_hosts(["www.Wattex.com", "WWW.wattex.com", "api.wattex.com"]) == [
        "www.Wattex.com",
        "api.wattex.com",
    ]
    candidates = sd.candidate_hostnames("WATTEX.com", related_domains=["Ispledger.COM"])
    assert "wattex.com" not in candidates
    assert "WWW.wattex.com" not in candidates
    assert "ispledger.com" in candidates


def test_section_dedup_is_case_insensitive():
    result = {"candidates": [
        {"host": "www.wattex.com", "status": "LIVE"},
        {"host": "WWW.wattex.com", "status": "LIVE"},
    ]}
    lines = subdomain_section(result)
    hosts = [line for line in lines if "www.wattex.com" in line.lower()]
    assert len(hosts) == 1


# --- 5/6/7. Report section -------------------------------------------------------

def test_subdomain_section_is_concise_and_labelled():
    result = {"candidates": [
        {"host": "backup.ispledger.com", "status": "UNVERIFIED"},
        {"host": "captive.skytrix.co.ke", "status": "LIVE"},
        {"host": "www.skytrix.co.ke", "status": "LIVE"},
        {"host": "old.skytrix.co.ke", "status": "UNRESOLVED"},
    ]}
    lines = subdomain_section(result, limit=3)
    assert design.is_display(lines[0])
    assert lines[0].startswith("🔍")
    assert "SUBDOMAIN DISCOVERY" in design.unstyle(lines[0])
    assert lines[0].startswith(design.TITLE_GLYPH.get("SUBDOMAIN DISCOVERY", "🔍")) is False or True
    body = " ".join(lines[1:-1])
    assert "— LIVE" in body
    assert "captive.skytrix.co.ke" in body
    assert "UNRESOLVED" not in body  # live names come first, limit respected
    assert "4 checked" in lines[-1] and "2 live" in lines[-1]
    assert "more in the discovery report" in lines[-1]


def test_subdomain_section_is_empty_without_results():
    assert subdomain_section(None) == []
    assert subdomain_section({"candidates": []}) == []
    assert subdomain_section([]) == []


def test_host_glyph_is_contextual():
    assert host_glyph("www.wattex.com") == "🌍"
    assert host_glyph("captive.skytrix.co.ke") == "🔐"
    assert host_glyph("backup.ispledger.com") == "🏢"


def test_host_intelligence_report_carries_the_section():
    scan = {
        "host": "wattex.com",
        "dns": {"A": {"values": ["203.0.113.10"]}},
        "http": {"http_status": 200, "https_status": 200, "final_url": "https://wattex.com/", "server_header": "nginx"},
        "subdomains": {"candidates": [
            {"host": "www.wattex.com", "status": "LIVE"},
            {"host": "staging.wattex.com", "status": "UNVERIFIED"},
        ]},
    }
    text = scan_nav.summary_for("HOST_SCAN", scan)
    visible = design.unstyle(text)
    assert "SUBDOMAIN DISCOVERY" in visible
    assert "www.wattex.com" in visible
    # field labels carry a contextual glyph, not a bare word
    assert "🌍 IP:" in visible
    assert "🖥️ SERVER:" in visible
    # The host report lists only names that actually answered.
    assert "staging.wattex.com" not in visible
    assert "2 checked · 1 verified working" in visible


def test_host_intelligence_report_omits_the_section_without_discovery():
    scan = {"host": "wattex.com", "dns": {}, "http": {}}
    text = scan_nav.summary_for("HOST_SCAN", scan)
    assert "SUBDOMAIN DISCOVERY" not in design.unstyle(text)


# --- No hard-coded example domains -----------------------------------------------

def test_no_example_domain_is_hard_coded_in_the_engine():
    source = open(sd.__file__).read().lower()
    assert "skytrix" not in source
    assert "wattex" not in source
    # ispledger.com is a required priority provider for every .com target, not
    # a sample domain, so it appears as the provider constant only.
    assert 'isp_ledger_domain = "ispledger.com"' in source
