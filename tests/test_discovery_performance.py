"""Controlled discovery timing and partial-source failure behaviour."""
import asyncio
import time

import pytest

from config.settings import Config
from discovery.subdomain_discovery import subdomain_discovery as sd


def _method(domain, wordlist=None):
    return set()


def test_discovery_limits_bound_stalls_without_dropping_labels(monkeypatch):
    monkeypatch.setattr(Config, "DISCOVERY_CONCURRENCY", 10)
    monkeypatch.setattr(Config, "DISCOVERY_DNS_TIMEOUT", 4)
    monkeypatch.setattr(Config, "DISCOVERY_SOURCE_TIMEOUT", 6)
    monkeypatch.setattr(Config, "CONN_TIMEOUT", 10)
    monkeypatch.setattr(Config, "RESP_TIMEOUT", 15)
    assert sd._discovery_concurrency() == 10
    assert sd._discovery_concurrency(4) == 4
    assert sd._discovery_concurrency(99) == 20
    assert sd._discovery_dns_timeout() == 4
    assert sd._discovery_source_timeout() == 6
    # The wider label set stays complete; limits change, not coverage.
    assert len(sd.DEFAULT_LABELS) >= 50
    assert len(sd.INFRA_LABELS) >= 16


@pytest.mark.asyncio
async def test_discovery_sources_overlap_and_validation_is_bounded(monkeypatch):
    monkeypatch.setattr(Config, "MAX_CONCURRENCY", 4)
    source_windows = {}
    dns_windows = []

    async def fake_crt(domain):
        start = time.monotonic()
        await asyncio.sleep(0.30)
        end = time.monotonic()
        source_windows["crt"] = (start, end)
        return {
            "api.example.com", "www.example.com", "blog.example.com",
            "shop.example.com", "*.example.com",
        }

    def fake_dnsbf(domain, wordlist=None):
        start = time.monotonic()
        time.sleep(0.30)
        end = time.monotonic()
        source_windows["dns"] = (start, end)
        return {
            "mail.example.com", "dev.example.com", "staging.example.com",
            "cdn.example.com", "portal.example.com",
        }

    def fake_wildcard(domain):
        start = time.monotonic()
        time.sleep(0.30)
        end = time.monotonic()
        source_windows["wildcard"] = (start, end)
        return []

    resolved = {
        "api.example.com", "www.example.com", "mail.example.com",
        "portal.example.com",
    }

    def fake_lookup(host, types=("A", "AAAA")):
        start = time.monotonic()
        time.sleep(0.05)
        dns_windows.append((start, time.monotonic()))
        if host in resolved:
            return ["203.0.113.10"], None
        return [], "nxdomain"

    async def fake_probe(host):
        await asyncio.sleep(0.08)
        return {
            "ok": True, "responded": True, "status": 200,
            "scheme": "https", "server": "nginx",
            "url": "https://" + host, "final_url": "https://" + host + "/",
            "elapsed_ms": 80,
        }

    monkeypatch.setattr(sd, "crtsh_subdomains", fake_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", fake_dnsbf)
    monkeypatch.setattr(sd, "wildcard_addresses", fake_wildcard)
    monkeypatch.setattr(sd, "dns_lookup", fake_lookup)

    started = time.monotonic()
    result = await sd.discover_subdomains(
        "example.com", labels=[], include_related=False,
        probe=fake_probe, concurrency=4,
    )
    elapsed = time.monotonic() - started

    # All three slow sources overlapped instead of running one after another.
    latest_start = max(start for start, _end in source_windows.values())
    earliest_end = min(end for _start, end in source_windows.values())
    assert latest_start < earliest_end, source_windows
    assert elapsed < 1.3, elapsed

    hosts = {item["host"] for item in result["candidates"]}
    assert len(hosts) >= 9
    assert result["confirmed"] and len(result["confirmed"]) == 4
    assert resolved <= set(result["confirmed"])
    assert "www.example.com" in hosts
    assert result["rejected"] and result["rejected"][0]["reason"].startswith("wildcard")
    assert result["source_errors"] == []
    # Bounded concurrency: no more than 4 checks start in one overlapping group.
    starts = sorted(start for start, _end in dns_windows)
    overlaps = 0
    for start in starts:
        active = sum(1 for s, e in dns_windows if s <= start < e)
        overlaps = max(overlaps, active)
    assert overlaps <= 4


@pytest.mark.asyncio
async def test_one_failing_source_does_not_discard_other_source_results(monkeypatch):
    async def broken_crt(domain):
        raise RuntimeError("crt.sh unavailable")

    def working_dns(domain, wordlist=None):
        return {"mail.example.com"}

    def broken_wildcard(domain):
        raise RuntimeError("wildcard probe failed")

    monkeypatch.setattr(sd, "crtsh_subdomains", broken_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", working_dns)
    monkeypatch.setattr(sd, "wildcard_addresses", broken_wildcard)
    monkeypatch.setattr(sd, "dns_lookup", lambda host, types=("A", "AAAA"): ([], "nxdomain"))

    result = await sd.discover_subdomains(
        "example.com", labels=[], include_related=False, probe=None,
    )
    hosts = {item["host"] for item in result["candidates"]}
    assert "mail.example.com" in hosts
    errors = {item["source"]: item["error"] for item in result["source_errors"]}
    assert "certificate transparency" in errors
    assert "wildcard probe" in errors
    assert "crt.sh unavailable" in errors["certificate transparency"]

    # A custom completion state is recorded instead of dropping the whole result.
    assert result["candidates"]
    assert all("mail.example.com" != item["host"] or
               item["status"] in (sd.UNRESOLVED, sd.UNAVAILABLE, sd.UNVERIFIED)
               for item in result["candidates"])
