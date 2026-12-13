"""PDF dashboard: emoji font, sections and clickable links."""
from bot.ui import design
from reports.pdf_report import _rich, _supports, host_scan_pdf

SCAN = {
    "target": "example.com", "host": "example.com", "ip": "93.184.216.34",
    "status": "SUCCESS", "timestamp": "2026-12-10T00:00:00Z",
    "http": {
        "https_status": 200, "http_status": 301,
        "final_url": "https://example.com/",
        "redirect_chain": ["https://example.com/"],
        "content_type": "text/html", "response_time_ms": 40,
        "server_header": "cloudflare",
        "security_headers": {"present": ["x-frame-options"], "missing": ["csp"]},
        "errors": [],
    },
    "dns": {"A": {"values": ["93.184.216.34"], "ttl": 300},
            "MX": {"values": ["10 mail.example.com"]}},
    "ip_intel": {"country": "US", "isp": "Test ISP", "asn": "AS1",
                 "org": "Example Org", "hosting": "Test Host",
                 "rdap": {"name": "TEST-NET", "org_name": "Example Org"}},
    "dnssec": {"status": "DNSSEC VALIDATED"},
    "server_tech": {"technologies": ["cloudflare"], "classification": "CDN",
                    "confidence": "MEDIUM"},
    "cdn": {"provider": "Cloudflare", "classification": "CDN"},
    "coverage": {"dns": "COMPLETED", "http": "COMPLETED",
                 "tls": "NOT TESTED", "ports": "FAILED"},
    "errors": ["registration lookup timed out"],
}


def test_emoji_font_is_embedded_and_used():
    data = host_scan_pdf(SCAN, job_id="JOB-TEST")
    assert data.startswith(b"%PDF")
    assert b"NotoEmoji" in data
    assert len(data) > 5000


def test_every_interface_glyph_exists_in_the_subset_font():
    missing = sorted({
        glyph for glyph in design.GLYPH.values()
        if glyph and not _supports(glyph[0])
    })
    assert missing == []


def test_emoji_are_wrapped_in_the_emoji_font():
    markup = _rich("🌐 Network Intelligence")
    assert 'name="NotoEmoji"' in markup
    assert "Network Intelligence" in markup


def test_report_shows_sections_and_links():
    data = host_scan_pdf(SCAN)
    for label in (
        b"NETWORK INTELLIGENCE", b"TECHNOLOGY INTELLIGENCE",
        b"DNS INTELLIGENCE", b"IP INTELLIGENCE",
        b"HTTP PERFORMANCE", b"SSL/TLS SECURITY", b"SERVER INFORMATION",
        b"HOSTING & INFRASTRUCTURE", b"INTELLIGENCE COVERAGE",
    ):
        assert label in data
    # The standalone security section is gone; its findings live elsewhere.
    assert b"SECURITY INTELLIGENCE" not in data
    assert b"Classification" not in data
    assert b"/URI" in data
    assert b"https://example.com/" in data


def test_coverage_shows_real_values():
    data = host_scan_pdf(SCAN)
    assert b"93.184.216.34" in data
    assert b"HTTPS 200" in data
    assert b"40 ms" in data
    assert b"Cloudflare" in data
    assert b"Reputation" not in data


def test_report_has_no_overview_or_reachability():
    data = host_scan_pdf(SCAN)
    assert b"INTELLIGENCE OVERVIEW" not in data
    assert b"Reachability" not in data
    assert b"COMPLETED" not in data


def test_redirect_and_investigation_evidence_reach_the_pdf():
    scan = dict(SCAN)
    scan["http"] = dict(SCAN["http"], redirect={
        "redirected": True, "status": 301, "destination": "https://example.com/",
        "redirects": 1, "final_status": 200, "final_url": "https://example.com/",
        "completion": "COMPLETE", "original_url": "http://example.com",
    })
    scan["isp_ledger"] = {
        "host": "example.ispledger.com", "verified": True, "http_status": 200,
        "final_url": "https://example.ispledger.com/", "redirects": [],
    }
    data = host_scan_pdf(scan)
    assert b"REDIRECT RESULT" in data
    assert b"REDIRECT DESTINATION" in data
    assert b"INVESTIGATION FINDING" in data
