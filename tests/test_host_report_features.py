"""Host report, menu hierarchy and live-check wiring."""
from unittest.mock import AsyncMock

from bot.handlers.scan_nav import exec_summary
from bot.handlers.scan_run import scan_options
from bot.keyboards.admin_kb import admin_full_menu, admin_main_menu
from bot.keyboards.user_kb import full_user_menu, user_main_menu
from bot.ui import design
from bot.ui.formatting import render
from scanner.host_scanner.host_scanner import format_host_report, scan_host


def _callbacks(markup):
    return [
        button.callback_data
        for row in markup.inline_keyboard
        for button in row
    ]


def test_notifications_live_in_the_full_menu_only():
    # The Main Dashboard tools never show notifications.  The full user menu
    # has the new Notifications button, and the internal admin tools menu keeps
    # its notification entry (mapped to the new screen).
    for main in (user_main_menu(), admin_main_menu()):
        calls = _callbacks(main)
        assert not any("notif:" in str(call) for call in calls)

    user_full = _callbacks(full_user_menu())
    assert "v3:notif:all:1" in user_full
    assert "notif:ALL" not in user_full

    admin_full = _callbacks(admin_full_menu())
    assert "notif:ALL" in admin_full or "v3:notif:all:1" in admin_full


def test_automatic_scan_includes_ports_and_subdomains():
    auto = scan_options("auto", [])
    assert auto["ports"] is True
    assert auto["subdomains"] is True
    custom = scan_options("custom", ["dns"])
    assert custom["ports"] is False
    assert custom["subdomains"] is False
    selected = scan_options("custom", ["ports", "subdomains"])
    assert selected["ports"] is True
    assert selected["subdomains"] is True


def _scan(**extra):
    scan = {
        "target": "example.com",
        "host": "example.com",
        "timestamp": "2026-12-12T00:00:00Z",
        "status": "SUCCESS",
        "ip": "93.184.216.34",
        "dns": {
            "A": {"values": ["93.184.216.34"], "ttl": 300, "error": None},
            "AAAA": {"values": [], "ttl": None, "error": "NO_ANSWER"},
            "MX": {"values": ["10 mail.example.com"], "ttl": 300, "error": None},
            "NS": {"values": ["ns1.example.com"], "ttl": 300, "error": None},
            "TXT": {"values": ["v=spf1 -all"], "ttl": 300, "error": None},
            "dnssec": {"status": "DNSSEC NOT ENABLED", "reason": "no DNSKEY and no DS"},
        },
        "ip_intel": {
            "asn": "AS13335 Cloudflare, Inc.",
            "org": "Cloudflare, Inc.",
            "isp": "Cloudflare, Inc.",
            "country": "United States",
            "hosting": True,
        },
        "http": {
            "http_status": 200,
            "https_status": 200,
            "final_url": "https://example.com/",
            "server_header": "cloudflare",
            "headers": {},
            "security_headers": {"present": ["x-frame-options"], "missing": ["csp"]},
            "errors": [],
        },
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_128_GCM_SHA256",
        "certificate_status": "CERTIFICATE VALID",
        "cert_not_after": "Feb 22 23:53:08 2027 GMT",
        "cert_remaining_days": 72,
        "cert_issuer": "Test CA",
        "sni": "example.com",
        "cdn": {"provider": "cloudflare", "classification": "CONFIRMED", "evidence": []},
        "server_tech": {"technologies": ["Cloudflare"], "confidence": "HIGH"},
        "ports": [
            {"port": 80, "transport": "TCP", "status": "OPEN", "service": "HTTP",
             "port_hint": "HTTP", "product": None, "version": None},
            {"port": 443, "transport": "TCP", "status": "OPEN", "service": "HTTPS",
             "port_hint": "HTTPS", "product": None, "version": None},
            {"port": 22, "transport": "TCP", "status": "TIMEOUT", "service": None,
             "port_hint": "SSH", "product": None, "version": None},
        ],
        "subdomains": {
            "candidates": [
                {"host": "app.example.com", "status": "LIVE"},
                {"host": "api.example.com", "status": "UNVERIFIED"},
            ],
            "confirmed": ["app.example.com"],
        },
        "coverage": {"dns": "COMPLETED", "http": "COMPLETED"},
        "errors": [],
    }
    scan.update(extra)
    return scan


def test_host_report_has_one_bold_heading_and_no_security_header_fields():
    markup = render(exec_summary(_scan()))
    assert "<b>🌐 HOST INTELLIGENCE REPORT</b>" in markup
    assert "SECURITY HEADERS" not in design.unstyle(markup).upper()
    assert "HEADERS PRESENT" not in design.unstyle(markup).upper()
    assert "HEADERS MISSING" not in design.unstyle(markup).upper()


def test_host_report_formats_asn_hosting_country_and_tls():
    text = exec_summary(_scan())
    assert "ASN: AS13335" in text
    assert "AS13335 Cloudflare, Inc." not in text
    assert "PROVIDER: Cloudflare, Inc. · hosting / datacenter" in text
    assert "COUNTRY: United States" in text
    assert "STATUS: ✅ VALID" in text
    assert "SNI: example.com" in text
    assert "EXPIRES: 2027-02-22T23:53:08+00:00" in text


def test_host_report_lists_ports_and_only_verified_subdomains():
    text = design.unstyle(exec_summary(_scan()))
    assert "OPEN: 80, 443" in text
    assert "FILTERED: 22" in text
    assert "VERIFIED: app.example.com" in text
    assert "api.example.com" not in text
    assert "UNSIGNED" in text
    assert "no DNSKEY and no DS" in text


def test_detailed_report_uses_the_same_honest_fields():
    report = design.unstyle(format_host_report(_scan()))
    assert "FULL HOST INTELLIGENCE REPORT" in report
    assert "SNI: example.com" in report
    assert "EXPIRES ON: 2027-02-22T23:53:08+00:00" in report
    assert "https://example.com/" in report
    assert "WORKING SUBDOMAINS: app.example.com" in report
    assert "api.example.com" not in report
    assert "PORTS & SERVICES" in report
    assert "Security headers" not in report


async def test_scan_host_collects_ports_and_verified_subdomains(monkeypatch):
    import scanner.host_scanner.host_scanner as hs
    import discovery.subdomain_discovery.subdomain_discovery as sd
    import scanner.port_scanner.port_scanner as ps

    def fake_dns(host, cancel_check=None):
        return {
            "A": {"values": ["93.184.216.34"], "ttl": 300, "error": None},
            "AAAA": {"values": [], "ttl": None, "error": "NO_ANSWER"},
            "MX": {"values": [], "ttl": None, "error": "NO_ANSWER"},
            "NS": {"values": [], "ttl": None, "error": "NO_ANSWER"},
            "TXT": {"values": [], "ttl": None, "error": "NO_ANSWER"},
            "CNAME": {"values": [], "ttl": None, "error": "NO_ANSWER"},
            "SOA": {"values": [], "ttl": None, "error": "NO_ANSWER"},
            "CAA": {"values": [], "ttl": None, "error": "NO_ANSWER"},
            "PTR": {"values": [], "error": "NO_IPS"},
            "dnssec": {"status": "DNSSEC NOT ENABLED", "reason": "no DNSKEY and no DS"},
        }

    async def fake_http(host, target, url):
        return {
            "http_status": 200, "https_status": 200,
            "final_url": "https://example.com/", "headers": {"server": "nginx"},
            "server_header": "nginx", "tls_version": "TLSv1.3",
            "certificate_status": "CERTIFICATE VALID",
            "cert_not_after": "Feb 22 23:53:08 2027 GMT",
            "cert_remaining_days": 72, "errors": [],
        }

    async def fake_ip(ip):
        return {"country": "US", "isp": "Test ISP", "org": "Test Org",
                "asn": "AS1 Test Org", "hosting": True}

    async def fake_ports(host, ports=None, **kwargs):
        return [
            {"port": port, "transport": "TCP", "status": "OPEN",
             "service": "HTTPS" if port == 443 else "HTTP",
             "port_hint": None, "product": None, "version": None}
            for port in ports
        ]

    async def fake_subdomains(host, labels=None, probe=None):
        return {
            "domain": host,
            "candidates": [{"host": "www.example.com", "status": "LIVE"}],
            "confirmed": ["www.example.com"],
            "unverified": [], "unresolved": [], "unavailable": [],
        }

    monkeypatch.setattr(hs, "dns_full", fake_dns)
    monkeypatch.setattr(hs, "http_analyze", fake_http)
    monkeypatch.setattr(hs, "domain_registration", AsyncMock(return_value={}))
    monkeypatch.setattr("intelligence.ip_intelligence.ip_intel.ip_lookup_basic", fake_ip)
    monkeypatch.setattr("intelligence.ip_intelligence.ip_intel.rdap_lookup", AsyncMock(return_value={}))
    async def fake_special(candidate):
        return {"host": candidate, "verified": False}

    monkeypatch.setattr(ps, "scan_ports", fake_ports)
    monkeypatch.setattr(sd, "discover_working_subdomains", fake_subdomains)
    monkeypatch.setattr(hs, "_isp_ledger_lookup", fake_special)

    scan = await scan_host(
        "example.com", options={"ports": True, "subdomains": True},
    )
    assert [p["port"] for p in scan["ports"]] == [80, 443, 22]
    assert scan["subdomains"]["confirmed"] == ["www.example.com"]
    assert scan["sni"] == "example.com"
    assert scan["tls_version"] == "TLSv1.3"


def test_ip_formatting_helpers_are_honest():
    from intelligence.ip_intelligence.ip_intel import (
        format_asn, format_country, format_hosting, split_asn,
    )
    assert split_asn("AS13335 Cloudflare, Inc.") == ("AS13335", "Cloudflare, Inc.")
    assert format_asn("13335") == "AS13335"
    assert format_asn("not-an-asn") == "not-an-asn"
    assert format_country("us") == "US"
    assert format_hosting({"isp": "Test ISP", "hosting": True}) == "Test ISP · hosting / datacenter"
    assert format_hosting({"hosting": True}) == "hosting / datacenter"
    assert format_hosting({}) is None


async def test_working_subdomain_discovery_marks_only_answered_names_live(monkeypatch):
    import discovery.subdomain_discovery.subdomain_discovery as sd

    def fake_dns(host, types=("A", "AAAA")):
        if host == "www.example.co.ke":
            return ["203.0.113.10"], None
        if host == "api.example.co.ke":
            return ["203.0.113.11"], None
        return [], "nxdomain"

    async def fake_probe(host):
        return host == "www.example.co.ke"

    monkeypatch.setattr(sd, "dns_lookup", fake_dns)
    result = await sd.discover_working_subdomains(
        "example.co.ke", labels=["www", "api", "mail"], probe=fake_probe,
    )
    assert result["confirmed"] == ["www.example.co.ke"]
    assert "api.example.co.ke" in result["unverified"]
    statuses = {row["host"]: row["status"] for row in result["candidates"]}
    assert statuses["www.example.co.ke"] == "LIVE"
    assert statuses["api.example.co.ke"] == "UNVERIFIED"
    assert statuses["mail.example.co.ke"] == "UNRESOLVED"


def test_tls_section_shows_the_host_scan_handshake():
    from bot.handlers.scan_nav import section_text
    text = section_text(_scan(), "tls")
    assert "SNI: example.com" in text
    assert "TLS VERSION: TLSv1.3" in text
    assert "CERTIFICATE STATUS: ✅ VALID" in text
    assert "EXPIRES ON: 2027-02-22T23:53:08+00:00" in text
    assert "REMAINING VALIDITY: 72 days" in text


def test_http_section_keeps_security_headers_out_of_the_main_report():
    from bot.handlers.scan_nav import section_text
    text = section_text(_scan(), "http")
    assert "SECURITY HEADERS SET" in design.unstyle(text).upper()
    assert "HEADERS NOT SET" in design.unstyle(text).upper()
    assert "https://example.com/" in text
    main = design.unstyle(exec_summary(_scan())).upper()
    assert "SECURITY HEADERS" not in main
