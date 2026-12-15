"""DNSSEC and port results in Telegram views, reports and comparisons."""
from bot.handlers.scan_nav import exec_summary, section_text, section_pages
from bot.keyboards.scan_nav_kb import scan_result_menu
from intelligence.dns.dnssec import STATUS_SIGNED_NOT_VALIDATED, STATUS_VALIDATED
from intelligence.historical_comparison import compare_host_scans
from scanner.host_scanner.host_scanner import format_host_report

DNSSEC_OK = {
    "status": STATUS_VALIDATED,
    "reason": "signatures verify from the root trust anchor to the answer",
    "validation_source": "LOCAL CRYPTOGRAPHIC CHAIN",
    "ad_label": "RESOLVER-REPORTED VALIDATION (AD FLAG)",
    "confidence": "HIGH",
    "signed_zone": "example.com.",
    "dnskey_count": 2,
    "ds_count": 1,
    "signatures": [
        {"type_covered": "A", "key_tag": 1234, "algorithm": "ECDSAP256SHA256",
         "expiration": "2027-01-01T00:00:00+00:00", "expired": False},
    ],
    "dnskey_records": [{"key_tag": 1234, "algorithm": "ECDSAP256SHA256", "flags": 257}],
    "ds_records": [{"key_tag": 1234, "algorithm": "ECDSAP256SHA256",
                    "digest_type": 2, "digest": "abcd..."}],
    "chain_steps": [{"zone": ".", "ds": "TRUST ANCHOR", "dnskey": "2 anchor key(s)",
                     "signature": "VALID"}],
}

PORTS = [
    {"port": 443, "status": "OPEN", "service": "HTTPS", "product": "nginx",
     "version": "1.24.0", "confidence": "HIGH", "banner": "HTTP/1.1 200 OK",
     "response_behavior": "HTTP RESPONSE", "latency_ms": 22,
     "tls": {"trust": "TLS VERIFIED (CERTIFICATE AND HOSTNAME)",
             "tls_version": "TLSv1.3", "cert_issuer": "Test CA", "error": None},
     "evidence": ["HTTP status line"], "error": None, "timestamp": "now"},
    {"port": 22, "status": "TIMEOUT", "service": None, "product": None, "version": None,
     "confidence": "NONE", "banner": None, "response_behavior": "CONNECT TIMEOUT",
     "latency_ms": None, "tls": None, "evidence": [], "error": "timeout",
     "timestamp": "now"},
]


def _host_scan(**extra):
    scan = {
        "target": "example.com", "host": "example.com", "ip": "93.184.216.34",
        "status": "SUCCESS", "timestamp": "2026-12-09T00:00:00Z",
        "http": {"https_status": 200, "http_status": 301, "final_url": "https://example.com/",
                 "redirect_chain": ["https://example.com/"], "redirect_statuses": [200],
                 "content_type": "text/html", "response_time_ms": 40,
                 "server_header": "cloudflare", "headers": {},
                 "security_headers": {"present": [], "missing": []}, "cookies": [],
                 "supported_methods": [], "errors": []},
        "ip_intel": {"country": "US", "isp": "Test ISP", "asn": "AS1", "classification": {}},
        "dns": {"A": {"values": ["93.184.216.34"], "ttl": 300, "error": None},
                "dnssec": DNSSEC_OK},
        "dnssec": DNSSEC_OK,
        "server_tech": {"technologies": ["cloudflare"], "classification": "CDN",
                        "confidence": "MEDIUM", "evidence": []},
        "cdn": {"provider": "Cloudflare", "classification": "CDN", "evidence": []},
        "coverage": {"dns": "COMPLETED", "dnssec": "COMPLETED"},
        "errors": [],
    }
    scan.update(extra)
    return scan


def test_summary_shows_dnssec_status():
    from bot.ui import design
    text = design.unstyle(exec_summary(_host_scan()))
    assert "SIGNED AND VALIDATED" in text
    assert "DNSSEC" in text
    assert "POWERED BY DEIZZEN 001" in text
    assert len(text) <= 5000


def test_dns_section_contains_dnssec_status():
    from bot.ui import design
    text = design.unstyle(section_text(_host_scan(), "dns"))
    assert "SIGNED AND VALIDATED" in text


def test_dnssec_section_lists_keys_and_warning():
    from bot.ui import design
    text = section_text(_host_scan(), "dnssec")
    assert "DNSSEC" in design.unstyle(text)
    assert "tag 1234" in text
    assert "resolver" in text


def test_signed_not_validated_is_shown_honestly():
    scan = _host_scan(dns={"dnssec": {
        "status": STATUS_SIGNED_NOT_VALIDATED,
        "reason": "no DS at the parent",
        "validation_source": "RECORDS AND RESOLVER BEHAVIOUR ONLY",
        "ad_label": "RESOLVER-REPORTED VALIDATION (AD FLAG)",
        "confidence": "MEDIUM",
        "dnskey_count": 2, "ds_count": 0, "signatures": [],
    }})
    text = section_text(scan, "dnssec")
    assert "SIGNED BUT NOT VALIDATED" in text
    assert "no DS at the parent" in text


def test_ports_section_shows_identification_and_policy():
    text = section_text(_host_scan(ports=PORTS), "ports")
    assert "OPEN · HTTPS · nginx 1.24.0" in text
    assert "TLS VERIFIED" in text
    assert "not proof of a vulnerable service" in text


def test_ports_section_without_data_is_clear():
    text = section_text(_host_scan(), "ports")
    assert "NOT TESTED" in text
    assert "no port scan was performed" in text


def test_port_scan_summary_and_pages():
    scan = {"host": "example.com", "timestamp": "now", "ports": PORTS,
            "allowlist": [80, 443, 22]}
    summary = exec_summary(scan)
    assert "TARGET: example.com" in summary
    assert "IDENTIFIED: 1" in summary
    pages = section_pages(scan, "full", {"kind": "PORT_SCAN"})
    assert "PORT & SERVICE IDENTIFICATION REPORT" in pages[0]


def test_port_result_keyboard_has_sections():
    markup = scan_result_menu("JOB1", "PORT_SCAN")
    callbacks = [b.callback_data for row in markup.inline_keyboard for b in row]
    assert "scanview:JOB1:ports" in callbacks
    assert "scanview:JOB1:full" in callbacks


def test_host_keyboard_offers_dnssec_and_services():
    markup = scan_result_menu("JOB2", "HOST_SCAN")
    callbacks = [b.callback_data for row in markup.inline_keyboard for b in row]
    assert "scanview:JOB2:dnssec" in callbacks
    assert "scanview:JOB2:ports" in callbacks


def test_full_report_includes_dnssec_and_port_parts():
    from bot.ui import design
    report = design.unstyle(format_host_report(_host_scan(ports=PORTS)))
    assert "DNSSEC" in report
    assert "PORTS & SERVICES" in report
    assert "OPEN · HTTPS · nginx 1.24.0" in report
    assert "not proof of a vulnerable service" in report
    assert "⚡ POWERED BY DEIZZEN 001" in report


def test_comparison_tracks_dnssec_and_ports():
    old = _host_scan(dns={"dnssec": {"status": "DNSSEC NOT ENABLED"}},
                     ports=[{"port": 80, "status": "OPEN", "service": "HTTP"}])
    new = _host_scan(ports=[{"port": 443, "status": "OPEN", "service": "HTTPS"}])
    diff = compare_host_scans(old, new)
    assert diff["dnssec_changed"] is True
    assert diff["dnssec"]["new"] == STATUS_VALIDATED
    assert diff["port_changes"]["opened"] == [443]
    assert diff["port_changes"]["closed"] == [80]
    assert "DNSSEC STATUS CHANGED" in diff["summary"]
