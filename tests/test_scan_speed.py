"""Scan engine: independent lookups run at the same time."""
import asyncio
import time

import scanner.host_scanner.host_scanner as hs


async def test_independent_lookups_run_together(monkeypatch):
    def slow_dns(host):
        time.sleep(0.6)
        return {"A": {"values": ["93.184.216.34"]}, "AAAA": {"values": []}}

    async def slow_registration(host):
        await asyncio.sleep(0.6)
        return {"status": "NOT FOUND (RDAP)"}

    async def slow_http(host, target, url):
        await asyncio.sleep(0.6)
        return {"http_status": None, "https_status": None, "errors": []}

    async def fake_ip(ip):
        return {"ip": ip}

    async def fake_rdap(ip):
        return {}

    monkeypatch.setattr(hs, "dns_full", slow_dns)
    monkeypatch.setattr(hs, "domain_registration", slow_registration)
    monkeypatch.setattr(hs, "http_analyze", slow_http)
    async def fake_special(candidate):
        return {"host": candidate, "verified": False, "reason": "not tested here"}

    monkeypatch.setattr(hs, "ip_lookup_basic", fake_ip)
    monkeypatch.setattr(hs, "rdap_lookup", fake_rdap)
    monkeypatch.setattr(hs, "_isp_ledger_lookup", fake_special)

    started = time.monotonic()
    scan = await hs.scan_host("example.com")
    elapsed = time.monotonic() - started

    # Every check still ran and its result is kept.
    assert scan["dns"]["A"]["values"] == ["93.184.216.34"]
    assert scan["registration"]["status"] == "NOT FOUND (RDAP)"
    assert scan["http"] == {"http_status": None, "https_status": None, "errors": []}
    # Serial execution would need about 1.8 s; overlapping needs about 0.6 s.
    assert elapsed < 1.3


async def test_dns_record_types_are_queried_together(monkeypatch):
    from intelligence.dns import dns_intel
    from intelligence.dns import dnssec as dnssec_mod

    calls = []

    def slow_resolve(hostname, rtype, servers=None, timeout=None):
        calls.append(rtype)
        time.sleep(0.1)
        return ["1.2.3.4"], 60, None

    monkeypatch.setattr(dns_intel, "resolve_records_ex", slow_resolve)
    monkeypatch.setattr(dns_intel, "resolve_ptr", lambda ip: ([], None))
    monkeypatch.setattr(
        dnssec_mod, "inspect_dnssec",
        lambda hostname, **kw: {"status": "DNSSEC NOT ENABLED"},
    )

    started = time.monotonic()
    result = dns_intel.dns_full("example.com")
    elapsed = time.monotonic() - started

    assert result["A"]["values"] == ["1.2.3.4"]
    assert set(calls) >= {"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"}
    # Eight serial queries would need about 0.8 s plus the resolver checks.
    assert elapsed < 0.6
