"""PDF dashboard: emoji font, sections and clickable links."""
from bot.ui import design
from reports.pdf_report import (
    _fit_text, _register_font, _rich, _supports, host_scan_pdf,
)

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
    _register_font()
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
        b"HOST ", b"DOMAIN SUMMARY", b"DNS ", b"DOMAIN DETAILS",
        b"DNSSEC", b"IP ", b"HOSTING", b"SERVER ", b"TECHNOLOGY",
        b"HTTP / HTTPS", b"TLS ", b"CERTIFICATES", b"SECURITY",
        b"CDN / PROXY", b"PERFORMANCE", b"REDIRECT INTELLIGENCE",
    ):
        assert label in data
    assert b"Classification" not in data
    assert b"/URI" in data
    assert b"https://example.com/" in data


def test_report_shows_real_values():
    data = host_scan_pdf(SCAN)
    assert b"93.184.216.34" in data
    assert b"200 OK" in data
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
    assert b"ORIGINAL" in data
    assert b"DESTINATION" in data
    assert b"REDIRECT INTELLIGENCE" in data
    assert b"INVESTIGATION FINDING" in data


def test_unsupported_pdf_emoji_falls_back_to_clean_text_not_a_dash_square():
    # NotoEmoji-Subset does not contain every registry icon (for example the
    # export tray).  The label must remain readable without a broken glyph.
    _register_font()
    markup = _rich("📤 Export CSV · ✅ Verified")
    assert "Export CSV" in markup
    assert "Verified" in markup
    assert ">-<" not in markup
    assert "📤" not in markup
    assert "NotoEmoji" in markup  # the supported check mark still renders


def test_pdf_with_mixed_supported_and_unsupported_icons_is_valid():
    data = host_scan_pdf(dict(SCAN, report_notes="📤 Export CSV ready ✅"), job_id="PDF-FALLBACK")
    assert data.startswith(b"%PDF")
    assert b"NotoEmoji" in data
    assert len(data) > 5000


def test_long_single_line_values_fit_with_an_ellipsis():
    from reportlab.pdfbase import pdfmetrics
    _register_font()
    fitted = _fit_text("a" * 400, "Helvetica", 8.4, 120)
    assert fitted.endswith("...")
    assert len(fitted) < 400
    assert pdfmetrics.stringWidth(fitted, "Helvetica", 8.4) <= 120


def test_multipage_pdf_with_long_hostname_and_values_is_complete():
    scan = dict(SCAN, host=("long-label-" * 18) + "example.com")
    scan["target"] = scan["host"]
    scan["http"] = dict(SCAN["http"], final_url="https://" + scan["host"] + "/" + "path/" * 20)
    scan["errors"] = ["warning " + str(i) + " " + "detail " * 20 for i in range(8)]
    data = host_scan_pdf(scan, job_id="PDF-LONG-MULTIPAGE")
    assert data.startswith(b"%PDF")
    # Uncompressed content must contain more than one page object.
    assert data.count(b"/Type /Page") >= 3
    assert b"PDF-LONG-MULTIPAGE" in data
    assert b"WARNINGS" in data
    assert len(data) > 10000
