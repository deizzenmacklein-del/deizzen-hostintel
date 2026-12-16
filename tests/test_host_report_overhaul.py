"""Host Scanner overhaul: emoji system, DNS, DNSSEC, TLS, ports and discovery."""
import pytest

from bot.handlers.scan_nav import exec_summary, section_text
from bot.ui import design
from bot.ui.formatting import render
from bot.ui.host_report import (
    certificate_state,
    dnssec_rows,
    dnssec_state,
    full_report_text,
    get_section,
    render_section,
    section_definitions,
    tls_rows,
)
from scanner.host_scanner.host_scanner import (
    _certificate_status,
    _parse_set_cookie,
    format_host_report,
)

SUBVIEWS = {
    "dns": "🧭",
    "dnssec": "🛡️",
    "ip": "🌍",
    "tech": "🖥️",
    "http": "🌐",
    "tls": "🔐",
    "ports": "🚪",
    "security": "🛡️",
    "cdn": "☁️",
    "perf": "⚡",
    "related": "🔍",
    "redirect": "🔗",
}


def _scan(**extra):
    scan = {
        "host": "example.com",
        "target": "example.com",
        "timestamp": "2026-12-13T00:00:00Z",
        "status": "SUCCESS",
        "ip": "93.184.216.34",
        "dns": {
            "A": {"values": ["93.184.216.34"], "ttl": 300, "error": None},
            "AAAA": {"values": [], "ttl": None, "error": "NO_ANSWER"},
            "CNAME": {"values": [], "ttl": None, "error": "NO_ANSWER"},
            "MX": {"values": ["10 mail.example.com"], "ttl": 600, "error": None},
            "NS": {"values": ["ns1.example.com"], "ttl": 900, "error": None},
            "TXT": {"values": ["v=spf1 -all"], "ttl": 300, "error": None},
            "SOA": {"values": ["ns1.example.com hostmaster.example.com 1 2 3 4 5"], "ttl": 300, "error": None},
            "CAA": {"values": [], "ttl": None, "error": "NO_ANSWER"},
            "PTR": {"values": [{"ip": "93.184.216.34", "values": ["host.example.net"], "error": None}], "error": None},
            "dnssec": {
                "status": "DNSSEC VALIDATED",
                "reason": "signatures verify from the root trust anchor to the answer",
                "validation_source": "LOCAL CRYPTOGRAPHIC CHAIN",
                "ad_label": "RESOLVER-REPORTED VALIDATION (AD FLAG)",
                "confidence": "HIGH",
                "dnskey_count": 2,
                "ds_count": 1,
                "signatures": [{"type_covered": "A", "key_tag": 1234, "expired": False}],
                "dnskey_records": [{"key_tag": 1234, "algorithm": "ECDSAP256SHA256"}],
                "ds_records": [{"key_tag": 1234, "algorithm": "ECDSAP256SHA256"}],
            },
        },
        "dnssec": {
            "status": "DNSSEC VALIDATED",
            "reason": "signatures verify from the root trust anchor to the answer",
            "validation_source": "LOCAL CRYPTOGRAPHIC CHAIN",
            "ad_label": "RESOLVER-REPORTED VALIDATION (AD FLAG)",
            "dnskey_count": 2,
            "ds_count": 1,
            "signatures": [{"type_covered": "A", "key_tag": 1234, "expired": False}],
            "dnskey_records": [{"key_tag": 1234, "algorithm": "ECDSAP256SHA256"}],
            "ds_records": [{"key_tag": 1234, "algorithm": "ECDSAP256SHA256"}],
        },
        "ip_intel": {
            "country": "US", "region": "California", "city": "San Francisco",
            "isp": "Example ISP", "org": "Example Org", "asn": "AS64500 Example Org",
            "hosting": True,
            "classification": {"public": True, "version": 4},
            "rdap": {"name": "EXAMPLE-NET", "org_name": "Example Org", "cidr": "93.184.216.0/24"},
        },
        "http": {
            "tested_url": "https://example.com/",
            "request_method": "GET",
            "http_status": 301,
            "https_status": 200,
            "final_url": "https://example.com/",
            "server_header": "nginx",
            "content_type": "text/html; charset=utf-8",
            "page_title": "Example",
            "canonical": "https://example.com/",
            "cookies": [{
                "name": "sid", "domain": "example.com", "path": "/",
                "expires": "Wed, 13 Dec 2027 00:00:00 GMT", "secure": True,
                "httponly": True, "samesite": "Lax",
            }],
            "headers": {"server": "nginx"},
            "security_headers": {
                "present": ["strict-transport-security"],
                "missing": ["content-security-policy"],
            },
            "supported_methods": ["GET", "HEAD"],
            "timings": {"dns_ms": 4, "tcp_ms": 12, "tls_ms": 20, "ttfb_ms": 28},
            "response_time_ms": 62,
            "http_to_https_redirect": True,
            "redirect": {
                "redirected": True, "original_url": "http://example.com/",
                "status": 301, "destination": "https://example.com/",
                "redirects": 1, "final_status": 200,
                "final_url": "https://example.com/", "completion": "COMPLETE",
            },
            "redirects": {
                "http": {
                    "redirected": True, "original_url": "http://example.com/",
                    "status": 301, "destination": "https://example.com/",
                    "redirects": 1, "final_status": 200,
                    "final_url": "https://example.com/", "completion": "COMPLETE",
                    "hops": [
                        {"status": 301, "location": "https://example.com/"},
                        {"status": 200, "location": None},
                    ],
                },
                "https": {"redirected": False, "completion": "NONE"},
            },
            "errors": [],
        },
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "certificate_status": "CERTIFICATE VALID",
        "cert_not_before": "Nov 24 23:48:34 2026 GMT",
        "cert_not_after": "Feb 22 23:53:08 2027 GMT",
        "cert_remaining_days": 71,
        "cert_issuer": "Example CA",
        "cert_subject": "example.com",
        "cert_san": ["example.com", "www.example.com"],
        "sni": "example.com",
        "server_tech": {
            "technologies": ["Nginx"], "classification": "CONFIRMED",
            "confidence": "HIGH", "evidence": ["server:nginx"],
        },
        "cdn": {
            "provider": "cloudflare", "classification": "CONFIRMED",
            "evidence": ["cf-ray"], "origin_uncertainty": "edge_ip_may_not_be_origin",
        },
        "ports": [
            {"port": 443, "transport": "TCP", "status": "OPEN", "service": "HTTPS",
             "product": "nginx", "version": "1.24", "confidence": "HIGH",
             "latency_ms": 22, "banner": "HTTP/1.1 200 OK", "evidence": ["HTTP status line"]},
            {"port": 22, "transport": "TCP", "status": "TIMEOUT", "service": None},
            {"port": 80, "transport": "TCP", "status": "CLOSED", "service": None},
            {"port": 8080, "transport": "TCP", "status": "ERROR", "service": None,
             "error": "connection reset"},
            {"port": 8443, "transport": "TCP", "status": "NOT TESTED", "service": None},
        ],
        "subdomains": {
            "domain": "example.com",
            "candidates": [
                {"host": "www.example.com", "status": "LIVE", "addresses": ["93.184.216.34"],
                 "http": {"responded": True, "attempts": [
                     {"scheme": "https", "status": 200, "url": "https://www.example.com/",
                      "final_url": "https://www.example.com/", "error": None},
                 ]}},
                {"host": "api.example.com", "status": "UNVERIFIED", "addresses": ["93.184.216.35"],
                 "http": {"responded": False, "attempts": []}},
            ],
            "special_candidates": ["example.ispledger.com"],
        },
        "isp_ledger": {
            "host": "example.ispledger.com", "verified": True, "http_status": 200,
            "final_url": "https://example.ispledger.com/", "redirects": [],
        },
        "errors": [],
    }
    scan.update(extra)
    return scan


def test_every_host_subview_uses_its_expected_heading_emoji():
    scan = _scan()
    for key, emoji in SUBVIEWS.items():
        first = section_text(scan, key).splitlines()[0]
        assert first.startswith(emoji + " "), (key, first)
        assert get_section(scan, key)["title"] in design.unstyle(first)


def test_overview_and_full_report_are_organized_and_not_placeholder_filled():
    scan = _scan()
    overview = design.unstyle(exec_summary(scan))
    assert overview.splitlines()[2] == "🌐 HOST INTELLIGENCE REPORT"
    assert "🔎 TARGET INFORMATION" in overview
    assert "🌍 IP INFORMATION" in overview
    assert "🏢 HOSTING PROVIDER" in overview
    assert "🖥️ SERVER" in overview
    assert "🔐 TLS CERTIFICATE" in overview
    assert "🔗 REDIRECT INTELLIGENCE" in overview
    assert "🚪 PORT SUMMARY" in overview
    assert "☁️ CDN / PROXY" in overview
    assert "🕒 SCAN TIME" in overview
    assert "UNKNOWN" not in overview

    full = design.unstyle(full_report_text(scan))
    assert "📄 FULL HOST INTELLIGENCE REPORT" in full
    assert "🌐 1. HOST & DOMAIN SUMMARY" in full
    assert "🧭 2. DNS & DOMAIN DETAILS" in full
    assert "🛡️ 3. DNSSEC" in full
    assert "🔐 7. TLS & CERTIFICATES" in full
    assert "🚪 8. PORTS & SERVICES" in full
    assert "🔍 12. SUBDOMAIN DISCOVERY" in full
    assert "🔗 13. REDIRECT INTELLIGENCE" in full
    assert "UNKNOWN" not in full


def test_dns_only_shows_real_records_and_explains_empty_ones():
    text = design.unstyle(section_text(_scan(), "dns"))
    assert "📍 A RECORDS: 93.184.216.34 · TTL 300s" in text
    assert "📧 MX RECORDS: 10 mail.example.com · TTL 600s" in text
    assert "📝 TXT RECORDS: v=spf1 -all · TTL 300s" in text
    assert "📡 PTR 93.184.216.34: host.example.net" in text
    assert "No record returned for: AAAA, CNAME, CAA." in text
    assert "AAAA: UNKNOWN" not in text
    assert "SOA: UNKNOWN" not in text


def test_dns_top_level_resolver_failure_is_not_an_empty_answer():
    text = design.unstyle(section_text(
        _scan(dns={"error": "SERVFAIL", "observed_at": "2026-12-13T00:00:00Z"}),
        "dns",
    ))
    assert "FAILED · SERVFAIL" in text
    assert "No record returned" not in text
    assert "Not queried" not in text


def test_dns_distinguishes_nxdomain_failure_and_not_performed():
    nx = _scan(dns={
        "A": {"values": [], "error": "NXDOMAIN"},
        "AAAA": {"values": [], "error": "NXDOMAIN"},
        "CNAME": {"values": [], "error": "NXDOMAIN"},
        "MX": {"values": [], "error": "NXDOMAIN"},
        "NS": {"values": [], "error": "NXDOMAIN"},
        "TXT": {"values": [], "error": "NXDOMAIN"},
        "SOA": {"values": [], "error": "NXDOMAIN"},
        "CAA": {"values": [], "error": "NXDOMAIN"},
        "PTR": {"values": [], "error": "NO_IPS"},
    })
    text = design.unstyle(section_text(nx, "dns"))
    assert "NXDOMAIN" in text
    assert "does not exist" in text

    failed = _scan(dns={
        "A": {"values": [], "error": "SERVFAIL"},
        "AAAA": {"values": [], "error": "NO_ANSWER"},
        "CNAME": {"values": [], "error": "NO_ANSWER"},
        "MX": {"values": [], "error": "NO_ANSWER"},
        "NS": {"values": [], "error": "NO_ANSWER"},
        "TXT": {"values": [], "error": "NO_ANSWER"},
        "SOA": {"values": [], "error": "NO_ANSWER"},
        "CAA": {"values": [], "error": "NO_ANSWER"},
        "PTR": {"values": [], "error": "NO_IPS"},
    })
    text = design.unstyle(section_text(failed, "dns"))
    assert "FAILED QUERIES: A (SERVFAIL)" in text
    assert "NXDOMAIN" not in text

    partial = _scan(dns={"A": {"values": ["93.184.216.34"], "error": None}})
    text = design.unstyle(section_text(partial, "dns"))
    assert "Not queried in this scan: AAAA, CNAME, MX, NS, TXT, SOA, CAA." in text


@pytest.mark.parametrize("status,expected", [
    ("DNSSEC VALIDATED", "✅ SIGNED AND VALIDATED"),
    ("DNSSEC SIGNED BUT NOT VALIDATED", "⚠️ SIGNED BUT NOT VALIDATED"),
    ("DNSSEC VALIDATION FAILED", "❌ SIGNED BUT VALIDATION FAILED"),
    ("DNSSEC NOT ENABLED", "ℹ️ UNSIGNED"),
    ("DNSSEC INDETERMINATE", "❔ INCONCLUSIVE"),
    ("DNSSEC LOOKUP FAILED", "❔ UNABLE TO VERIFY"),
    ("NOT APPLICABLE", "ℹ️ NOT APPLICABLE"),
])
def test_dnssec_status_vocabulary_is_explicit(status, expected):
    word, _mark = dnssec_state({"status": status})
    assert word in expected
    rows, _available = dnssec_rows(_scan(dns={"dnssec": {"status": status, "reason": "evidence"}}))
    rendered = render_section({"emoji": "🛡️", "title": "DNSSEC", "rows": rows})
    assert expected in design.unstyle(rendered)


def test_unsigned_result_does_not_show_a_contradictory_failure():
    scan = _scan(dns={"dnssec": {
        "status": "DNSSEC NOT ENABLED", "reason": "no DNSKEY at the zone and no DS at the parent",
        "local_errors": ["root DNSKEY not available (SERVFAIL)"],
    }})
    text = design.unstyle(section_text(scan, "dnssec"))
    assert "UNSIGNED" in text
    assert "VALIDATION ISSUE" not in text
    assert "SIGNED BUT VALIDATION FAILED" not in text


@pytest.mark.parametrize("extra,state,fragment", [
    ({"certificate_status": "CERTIFICATE VALID", "cert_remaining_days": 40}, "VALID", "40 days"),
    ({"certificate_status": "CERTIFICATE VALID", "cert_not_after": "Jan 01 00:00:00 2020 GMT",
      "cert_remaining_days": -5}, "EXPIRED", "DAYS OVERDUE:"),
    ({"certificate_status": "CERTIFICATE NOT YET VALID", "cert_not_before": "Jan 01 00:00:00 2099 GMT"},
     "NOT YET VALID", "NOT YET VALID"),
    ({"certificate_status": "HOSTNAME MISMATCH"}, "HOSTNAME MISMATCH", "MISMATCH"),
    ({"certificate_status": "CERTIFICATE INVALID"}, "INVALID OR UNTRUSTED", "INVALID OR UNTRUSTED"),
])
def test_certificate_states_are_distinct(extra, state, fragment):
    scan = _scan()
    scan.update(extra)
    result = certificate_state(scan)
    assert result["state"] == state
    text = design.unstyle(section_text(scan, "tls"))
    assert fragment in text
    if state == "VALID":
        assert "HOSTNAME VERIFICATION: ✅ VERIFIED" in text
        assert "SNI: example.com" in text


def test_untrusted_certificate_is_reported_without_a_verified_badge():
    scan = {
        "host": "self-signed.example",
        "certificate_error": "[SSL: CERTIFICATE_VERIFY_FAILED] self-signed certificate",
        "http": {"https_status": None, "http_status": None, "errors": []},
    }
    rows, available = tls_rows(scan)
    text = design.unstyle(render_section({"emoji": "🔐", "title": "TLS", "rows": rows}))
    assert available is True
    assert "INVALID OR UNTRUSTED" in text
    assert "✅ VERIFIED" not in text
    assert "No TLS handshake" not in text

    expired = _scan(
        certificate_status="CERTIFICATE EXPIRED",
        tls_verification="TLS UNVERIFIED",
        certificate_error="certificate has expired",
    )
    expired_text = design.unstyle(section_text(expired, "tls"))
    assert "EXPIRED" in expired_text
    assert "HOSTNAME VERIFICATION: ❔ UNABLE TO VERIFY" in expired_text
    assert "✅ VERIFIED" not in expired_text


def test_certificate_status_names_the_specific_verification_failure():
    details = {
        "cert_not_before": "Jan 01 00:00:00 2020 GMT",
        "cert_not_after": "Jan 02 00:00:00 2020 GMT",
        "hostname_ok": True,
    }
    assert _certificate_status(details, "certificate has expired") == "CERTIFICATE EXPIRED"
    details["cert_not_after"] = "Jan 02 00:00:00 2099 GMT"
    assert _certificate_status(details, "self-signed certificate") == "CERTIFICATE INVALID"
    details["hostname_ok"] = False
    assert _certificate_status(details, "Hostname mismatch") == "CERTIFICATE HOSTNAME MISMATCH"


def test_certificate_unavailable_and_unable_to_verify_are_not_called_valid():
    unavailable = _scan()
    for key in (
        "tls_version", "certificate_status", "cert_not_after", "cert_not_before",
        "cert_remaining_days", "cert_issuer", "cert_subject", "sni",
    ):
        unavailable.pop(key, None)
    unavailable["http"] = {"http_status": None, "https_status": None, "errors": []}
    assert certificate_state(unavailable)["state"] == "UNAVAILABLE"
    text = design.unstyle(section_text(unavailable, "tls"))
    assert "No TLS handshake" in text
    assert "VALID" not in text.replace("INVALID", "")

    unable = _scan(certificate_status=None, cert_not_after=None,
                   cert_remaining_days=None, cert_issuer=None, cert_subject=None)
    assert certificate_state(unable)["state"] == "UNABLE TO VERIFY"
    assert "UNABLE TO VERIFY" in design.unstyle(section_text(unable, "tls"))


def test_ports_are_grouped_open_first_and_closed_is_concise():
    text = design.unstyle(section_text(_scan(), "ports"))
    assert text.index("🟢 PORT 443/TCP") < text.index("🔴 CLOSED")
    assert "OPEN · HTTPS · nginx 1.24 · confidence HIGH · 22 ms" in text
    assert "🟠 FILTERED: 22/TCP" in text
    assert "🔴 CLOSED: 80/TCP" in text
    assert "❌ UNREACHABLE: 8080/TCP (connection reset)" in text
    assert "❔ UNTESTED: 8443/TCP" in text
    closed_line = next(line for line in text.splitlines() if "CLOSED:" in line)
    assert "ms" not in closed_line
    assert "confidence" not in closed_line


def test_http_section_shows_method_cookies_canonical_and_measured_timings():
    text = design.unstyle(section_text(_scan(), "http"))
    assert "REQUEST METHOD: GET" in text
    assert "CANONICAL URL: https://example.com/" in text
    assert "🍪 COOKIE SID: domain example.com · path /" in text
    assert "Secure" in text and "HttpOnly" in text and "SameSite Lax" in text
    assert "🧭 DNS RESOLUTION: 4 ms" in text
    assert "🔌 TCP CONNECTION: 12 ms" in text
    assert "🔐 TLS HANDSHAKE: 20 ms" in text
    assert "📡 TIME TO FIRST BYTE: 28 ms" in text
    assert "🕒 TOTAL REQUEST TIME: 62 ms" in text
    assert "301 Moved Permanently -> https://example.com/" in text


def test_http_failure_never_invents_a_final_url():
    scan = _scan(http={
        "tested_url": "https://down.example/", "request_method": "GET",
        "final_url": None, "http_status": None, "https_status": None,
        "errors": ["https: connect_failed: refused"],
    })
    text = design.unstyle(section_text(scan, "http"))
    assert "FINAL URL" not in text
    assert "REQUEST ERROR: https: connect_failed: refused" in text


def test_set_cookie_parser_keeps_expiry_and_attributes():
    cookies = _parse_set_cookie(
        "sid=abc; Domain=example.com; Path=/; Expires=Wed, 13 Dec 2027 00:00:00 GMT; "
        "Secure; HttpOnly; SameSite=Lax, theme=dark; Path=/"
    )
    assert [cookie["name"] for cookie in cookies] == ["sid", "theme"]
    assert cookies[0]["expires"] == "Wed, 13 Dec 2027 00:00:00 GMT"
    assert cookies[0]["secure"] is True and cookies[0]["httponly"] is True
    assert cookies[0]["samesite"] == "Lax"
    assert cookies[1]["path"] == "/"


def test_server_cdn_and_performance_have_no_fabricated_confidence():
    scan = _scan()
    tech = design.unstyle(section_text(scan, "tech"))
    assert tech.count("SERVER SOFTWARE") == 1
    assert "✅ CONFIRMED TECHNOLOGIES: Nginx" in tech
    assert "Supporting evidence: server:nginx" in tech

    cdn = design.unstyle(section_text(scan, "cdn"))
    assert "STATUS: ✅ CONFIRMED" in cdn
    assert "DETECTION CONFIDENCE: HIGH" in cdn

    none = _scan(cdn={"provider": None, "classification": "NOT DETECTED", "evidence": []})
    cdn_text = design.unstyle(section_text(none, "cdn"))
    assert "NO EVIDENCE FOUND" in cdn_text
    assert "does not prove one is absent" in cdn_text

    unavailable = _scan(cdn={}, http={"http_status": None, "https_status": None, "errors": []})
    assert "could not run" in design.unstyle(section_text(unavailable, "cdn"))


def test_co_ke_discovery_shows_both_priority_candidates_and_real_results():
    scan = _scan(host="login.skytrix.co.ke", target="login.skytrix.co.ke", subdomains={
        "domain": "login.skytrix.co.ke",
        "candidates": [
            {"host": "www.skytrix.co.ke", "status": "LIVE", "addresses": ["203.0.113.10"],
             "http": {"responded": True, "attempts": [
                 {"scheme": "https", "status": 200, "url": "https://www.skytrix.co.ke/",
                  "final_url": "https://www.skytrix.co.ke/", "error": None},
             ]}},
            {"host": "captive.skytrix.co.ke", "status": "UNRESOLVED", "addresses": [],
             "error": "nxdomain"},
        ],
        "special_candidates": [],
    })
    text = design.unstyle(section_text(scan, "related"))
    assert "TARGET: login.skytrix.co.ke" in text
    assert "www.skytrix.co.ke" in text
    assert "captive.skytrix.co.ke" in text
    assert "✅ WWW.SKYTRIX.CO.KE: LIVE" in text
    assert "❌ CAPTIVE.SKYTRIX.CO.KE: UNRESOLVED" in text
    assert "DNS: 203.0.113.10" in text
    assert "HTTP/HTTPS: HTTPS 200 OK" in text
    assert "DNS: No record (NXDOMAIN)" in text
    assert "HTTP/HTTPS: Not tested (no DNS)" in text
    # The complete input hostname is never used as the root domain.
    assert "www.login.skytrix.co.ke" not in text
    assert "captive.login.skytrix.co.ke" not in text


def test_com_discovery_tests_www_and_isp_ledger_but_hides_the_special_host():
    scan = _scan(subdomains={
        "domain": "wattex.com",
        "candidates": [
            {"host": "www.wattex.com", "status": "UNRESOLVED", "addresses": []},
            {"host": "api.wattex.com", "status": "LIVE", "addresses": ["203.0.113.10"]},
        ],
        "special_candidates": ["wattex.ispledger.com"],
    })
    text = design.unstyle(section_text(scan, "related"))
    # The .com discovery rule does not generate www.<submitted-target>.
    assert "www.wattex.com" not in text
    assert "api.wattex.com" in text
    assert "wattex.ispledger.com" not in text
    assert "INVESTIGATION FINDING" in text
    # The special candidate is evidence, not an ordinary discovery result.
    assert "✅ WATTEX.ISPLEDGER.COM" not in text


def test_partial_scan_has_no_unknown_placeholder_and_renders_safely():
    scan = {"host": "example.com"}
    text = exec_summary(scan)
    assert "UNKNOWN" not in design.unstyle(text)
    markup = render(section_text(scan, "tls"))
    assert "No TLS handshake" in markup
    assert "<script>" not in render(exec_summary({"host": "<script>x</script>"}))


def test_full_report_does_not_repeat_the_dnssec_section_inside_dns():
    full_sections = {item["key"]: item for item in section_definitions(_scan(), full=True)}
    dns_labels = [label for _kind, label, _value in full_sections["dns"]["rows"]]
    assert not any("DNSSEC" in label.upper() for label in dns_labels)

    submenu_sections = {item["key"]: item for item in section_definitions(_scan(), full=False)}
    submenu_labels = [label for _kind, label, _value in submenu_sections["dns"]["rows"]]
    assert any("DNSSEC" in label.upper() for label in submenu_labels)


def test_full_report_and_pdf_share_the_section_order():
    sections = [item["title"] for item in __import__("bot.ui.host_report", fromlist=["section_definitions"]).section_definitions(_scan(), full=True)]
    expected = [
        "HOST & DOMAIN SUMMARY", "DNS & DOMAIN DETAILS", "DNSSEC",
        "IP & HOSTING", "SERVER & TECHNOLOGY", "HTTP / HTTPS",
        "TLS & CERTIFICATES", "PORTS & SERVICES", "SECURITY",
        "CDN / PROXY", "PERFORMANCE", "SUBDOMAIN DISCOVERY",
        "REDIRECT INTELLIGENCE",
    ]
    assert sections == expected
    report = design.unstyle(format_host_report(_scan()))
    assert "Security headers" not in report
    assert report.count("FULL HOST INTELLIGENCE REPORT") == 1


def test_user_facing_urls_are_sanitised():
    scan = _scan()
    scan["http"] = dict(scan["http"], final_url=(
        "https://user:pass@example.com/private?token=secret&view=full"
    ), canonical="https://example.com/?session=abc")
    visible = design.unstyle(exec_summary(scan))
    assert "secret" not in visible
    assert "user:pass" not in visible
    assert "example.com" in visible
    http_text = design.unstyle(section_text(scan, "http"))
    assert "token=redacted" in http_text
    assert "session=redacted" in http_text


def test_host_keyboard_offers_the_redirect_view():
    from bot.keyboards.scan_nav_kb import scan_result_menu
    callbacks = [
        button.callback_data
        for row in scan_result_menu("JOB1", "HOST_SCAN").inline_keyboard
        for button in row
    ]
    assert "scanview:JOB1:redirect" in callbacks
    assert "scanview:JOB1:related" in callbacks


def test_full_report_keeps_scan_warnings():
    scan = _scan(errors=["registration lookup timed out"])
    text = design.unstyle(full_report_text(scan))
    assert "⚠️ WARNINGS" in text
    assert "registration lookup timed out" in text
    pdf = __import__("reports.pdf_report", fromlist=["host_scan_pdf"]).host_scan_pdf(scan)
    assert b"WARNINGS" in pdf
    assert b"registration lookup timed out" in pdf


async def test_transport_records_first_byte_evidence():
    from security.ssrf import _read_http_response

    class Reader:
        def __init__(self):
            self.chunks = [
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                b"",
            ]

        async def read(self, _size):
            return self.chunks.pop(0)

    first_byte = {}
    status, _headers, _body, error, _truncated = await _read_http_response(
        Reader(), 1024, 4096, "HEAD", first_byte=first_byte,
    )
    assert status == 200
    assert error is None
    assert first_byte.get("at") is not None
