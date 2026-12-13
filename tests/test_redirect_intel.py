"""Redirect intelligence: real hop evidence, honest completion states, report output."""
import pytest

from bot.handlers import scan_nav
from bot.ui import design
from intelligence.redirect_intel.redirect_intel import (
    build_redirect_intel,
    count_redirects,
    primary_redirect,
    sanitize_url,
)
from scanner.host_scanner.host_scanner import format_host_report


def _trace(*hops):
    return [
        {"url": url, "status": status, "location": location}
        for url, status, location in hops
    ]


def _intel(trace, final_status=200, final_url=None, error=None):
    return build_redirect_intel(
        "http://example.com", trace=trace,
        final_status=final_status, final_url=final_url, error=error,
    )


# --- Evidence ---------------------------------------------------------------------

def test_http_to_https_redirect_is_captured():
    intel = _intel(_trace(
        ("http://example.com", 301, "https://example.com/"),
        ("https://example.com/", 200, None),
    ), final_url="https://example.com/")
    assert intel["redirected"] is True
    assert intel["original_url"] == "http://example.com"
    assert intel["status"] == 301
    assert intel["destination"] == "https://example.com/"
    assert intel["redirects"] == 1
    assert intel["final_status"] == 200
    assert intel["completion"] == "COMPLETE"


def test_www_and_non_www_redirects_are_captured():
    to_www = _intel(_trace(
        ("https://example.com/", 308, "https://www.example.com/"),
        ("https://www.example.com/", 200, None),
    ), final_url="https://www.example.com/")
    to_root = build_redirect_intel(
        "https://www.example.com/",
        trace=_trace(
            ("https://www.example.com/", 301, "https://example.com/"),
            ("https://example.com/", 200, None),
        ),
        final_status=200, final_url="https://example.com/",
    )
    assert (to_www["status"], to_www["destination"]) == (308, "https://www.example.com/")
    assert (to_root["status"], to_root["destination"]) == (301, "https://example.com/")


def test_domain_to_domain_redirect_is_captured():
    intel = _intel(_trace(
        ("http://example.com", 302, "https://other.test/landing"),
        ("https://other.test/landing", 200, None),
    ), final_url="https://other.test/landing")
    assert intel["destination"] == "https://other.test/landing"
    assert intel["final_url"] == "https://other.test/landing"


def test_multi_hop_chain_keeps_intermediate_destinations():
    intel = _intel(_trace(
        ("http://example.com", 301, "https://example.com/"),
        ("https://example.com/", 302, "https://www.example.com/"),
        ("https://www.example.com/", 200, None),
    ), final_url="https://www.example.com/")
    assert intel["redirects"] == 2
    assert intel["intermediate"] == ["https://example.com/"]
    assert intel["final_url"] == "https://www.example.com/"


@pytest.mark.parametrize("code", (301, 302, 303, 307, 308))
def test_supported_redirect_codes_are_kept(code):
    intel = _intel(_trace(
        ("http://example.com", code, "https://example.com/"),
        ("https://example.com/", 200, None),
    ))
    assert intel["status"] == code
    assert intel["redirects"] == 1


def test_redirect_loop_is_reported_as_a_loop():
    intel = _intel(
        _trace(
            ("http://example.com", 301, "https://example.com/"),
            ("https://example.com/", 302, "http://example.com"),
        ),
        final_status=None, error="redirect_loop",
    )
    assert intel["completion"] == "LOOP"
    assert intel["redirects"] == 2


def test_redirect_limit_is_not_reported_as_none():
    intel = _intel(
        _trace(
            ("http://example.com", 301, "https://example.com/a"),
            ("https://example.com/a", 302, "https://example.com/b"),
        ),
        final_status=None, error="too_many_redirects",
    )
    assert intel["completion"] == "LIMIT REACHED"


def test_failed_redirect_is_distinguished_from_no_redirect():
    failed = _intel(
        _trace(("http://example.com", 301, "https://blocked.test/")),
        final_status=None, error="blocked_redirect",
    )
    none = _intel(_trace(("http://example.com", 200, None)), final_status=200)
    assert failed["completion"] == "FAILED"
    assert failed["error"] == "blocked_redirect"
    assert none["completion"] == "NONE"
    assert none["redirected"] is False


def test_redirect_without_a_location_header_is_not_a_complete_chain():
    intel = _intel(_trace(("http://example.com", 301, None)), final_status=301)
    assert intel["completion"] == "NO DESTINATION"
    assert intel["destination"] is None


def test_primary_redirect_prefers_the_https_chain():
    http_intel = _intel(_trace(
        ("http://example.com", 301, "https://example.com/"),
        ("https://example.com/", 200, None),
    ))
    https_intel = build_redirect_intel(
        "https://www.example.com/",
        trace=_trace(
            ("https://www.example.com/", 301, "https://example.com/"),
            ("https://example.com/", 200, None),
        ),
        final_status=200, final_url="https://example.com/",
    )
    assert primary_redirect(http_intel, https_intel) is https_intel
    assert primary_redirect(http_intel, None) is http_intel


# --- User-facing safety -----------------------------------------------------------

def test_sensitive_values_are_not_shown_in_redirect_destinations():
    url = sanitize_url(
        "https://user:secret@example.com:8443/login?token=abc&next=%2Fhome&session=xyz#top"
    )
    assert "user" not in url
    assert "secret" not in url
    assert "token=redacted" in url
    assert "session=redacted" in url
    assert "next=%2Fhome" in url
    assert "#top" not in url
    assert url.startswith("https://example.com:8443/login?")

    intel = _intel(_trace(
        ("http://example.com", 302, "https://other.test/?key=abc123&page=2"),
        ("https://other.test/?key=abc123&page=2", 200, None),
    ))
    assert "abc123" not in str(intel["destination"])
    assert "redacted" in intel["destination"]


def test_invalid_port_cannot_reintroduce_credentials():
    url = sanitize_url(
        "https://user:secret@example.com:99999/login?token=abc&next=%2Fhome"
    )
    assert "user" not in url
    assert "secret" not in url
    assert "abc" not in url
    assert url.startswith("https://example.com/login?")
    assert "token=redacted" in url

    intel = _intel(_trace(
        ("http://example.com", 302, "https://user:secret@evil.test:99999/?token=abc"),
        ("https://evil.test:99999/?token=abc", 200, None),
    ))
    assert "secret" not in str(intel["destination"])
    assert "abc" not in str(intel["destination"])


def test_malformed_urls_do_not_fall_back_to_raw_text():
    assert sanitize_url("https://user:secret@[bad/path?token=abc") == "invalid URL"
    relative = sanitize_url("//user:secret@example.com/path?token=abc")
    assert "user" not in relative and "secret" not in relative
    assert "token=redacted" in relative


# --- Report presentation ----------------------------------------------------------

def _scan(redirect):
    return {
        "target": "example.com", "host": "example.com",
        "timestamp": "2026-12-12T00:00:00Z", "status": "SUCCESS",
        "dns": {"A": {"values": ["93.184.216.34"]}},
        "http": {
            "http_status": 200, "https_status": 200,
            "final_url": "https://example.com/",
            "redirect": redirect,
            "redirects": {"http": redirect},
            "redirect_chain": ["http://example.com", "https://example.com/"],
            "redirect_statuses": [301, 200],
            "server_header": "nginx", "errors": [],
        },
        "cdn": {"provider": "cloudflare", "classification": "CONFIRMED"},
        "server_tech": {"technologies": ["Nginx"]},
        "coverage": {}, "errors": [],
    }


def test_report_shows_the_concise_redirect_summary():
    intel = _intel(_trace(
        ("http://example.com", 301, "https://example.com/"),
        ("https://example.com/", 200, None),
    ), final_url="https://example.com/")
    text = scan_nav.exec_summary(_scan(intel))
    visible = design.unstyle(text)
    assert "REDIRECT INTELLIGENCE" in visible
    assert "ORIGINAL: http://example.com" in visible
    assert "STATUS: 301 Moved Permanently" in visible
    assert "DESTINATION: https://example.com/" in visible
    assert "REDIRECTS: 1" in visible
    assert "FINAL STATUS: 200 OK" in visible


def test_report_says_when_no_redirect_was_detected():
    intel = _intel(_trace(("https://example.com/", 200, None)), final_status=200)
    text = scan_nav.exec_summary(_scan(intel))
    assert "REDIRECT: None detected" in design.unstyle(text)


def test_report_does_not_call_a_failed_check_absent():
    intel = _intel([], final_status=None, error="connect_failed: refused")
    visible = design.unstyle(scan_nav.exec_summary(_scan(intel)))
    assert "REDIRECT CHECK: FAILED" in visible
    assert "None detected" not in visible


def test_failed_redirect_chain_is_shown_as_incomplete():
    intel = _intel(
        _trace(("http://example.com", 301, "https://blocked.test/")),
        final_status=None, error="blocked_redirect",
    )
    visible = design.unstyle(scan_nav.exec_summary(_scan(intel)))
    assert "COMPLETION: FAILED" in visible
    assert "None detected" not in visible


def test_detailed_http_view_keeps_the_hop_evidence():
    intel = _intel(_trace(
        ("http://example.com", 301, "https://example.com/"),
        ("https://example.com/", 200, None),
    ), final_url="https://example.com/")
    text = design.unstyle(scan_nav.section_text(_scan(intel), "http"))
    assert "REDIRECT EVIDENCE" in text
    assert "HTTP REDIRECT: COMPLETE" in text
    assert "301 Moved Permanently -> https://example.com/" in text
    assert "final 200 OK · https://example.com/" in text


def test_full_report_keeps_the_redirect_evidence():
    intel = _intel(_trace(
        ("http://example.com", 301, "https://example.com/"),
        ("https://example.com/", 200, None),
    ), final_url="https://example.com/")
    report = design.unstyle(format_host_report(_scan(intel)))
    assert "HTTPS REDIRECT: COMPLETE" in report or "HTTP REDIRECT: COMPLETE" in report
    assert "301 Moved Permanently -> https://example.com/" in report
    assert "final 200 OK · https://example.com/" in report
    assert "HOP COUNT: 1" in report


# --- Scanner integration ----------------------------------------------------------

@pytest.mark.asyncio
async def test_http_analyze_builds_redirect_intelligence_from_engine_evidence(monkeypatch):
    import scanner.host_scanner.host_scanner as hs
    from intelligence.http_engines import host_adapter

    def fake_measure(host, port, scheme):
        return {}

    async def fake_fetch_scheme(scheme, host, path, *, timeout=None,
                                max_redirects=None, manager=None,
                                cancel_check=None):
        headers = {"content-type": "text/html", "server": "nginx"}
        if scheme == "http":
            trace = _trace(
                ("http://example.com", 301, "https://example.com/"),
                ("https://example.com/", 200, None),
            )
            return {
                "status": 200, "final_url": "https://example.com/",
                "chain": ["http://example.com", "https://example.com/"],
                "trace": trace, "headers": headers,
                "content_type": "text/html", "content_length": None,
                "bytes": 30, "elapsed": 12, "server": "nginx",
                "text": "<title>Example</title>", "error": None,
                "failure": None, "timings": {"total_ms": 12},
                "cookies": [], "engine_record": {"engine": "curl", "status": 200},
            }
        return {
            "status": 200, "final_url": "https://example.com/",
            "chain": ["https://example.com/"],
            "trace": [{"url": "https://example.com/", "status": 200, "location": None}],
            "headers": headers, "content_type": "text/html",
            "content_length": None, "bytes": 30, "elapsed": 10,
            "server": "nginx", "text": "<title>Example</title>",
            "error": None, "failure": None, "timings": {"total_ms": 10},
            "cookies": [], "engine_record": {"engine": "curl", "status": 200},
        }

    async def fake_probe_method(url, method, *, timeout=None, manager=None,
                                cancel_check=None):
        return {"status": 200, "allowed": None,
                "engine_record": {"engine": "curl", "status": 200}}

    monkeypatch.setattr(host_adapter, "fetch_scheme", fake_fetch_scheme)
    monkeypatch.setattr(host_adapter, "probe_method", fake_probe_method)
    monkeypatch.setattr(hs, "_measure_connection", fake_measure)

    result = await hs.http_analyze("example.com", "example.com", "https://example.com")

    intel = result["redirect"]
    assert intel["redirected"] is True
    assert intel["status"] == 301
    assert intel["destination"] == "https://example.com/"
    assert intel["final_status"] == 200
    assert intel["completion"] == "COMPLETE"
    assert result["http_to_https_redirect"] is True
    assert result["redirect_statuses"] == [301, 200]
    # The HTTPS probe had no redirect of its own.
    assert result["redirects"]["https"]["redirected"] is False
    assert result["engines"]


def test_redirect_count_ignores_the_final_response():
    assert count_redirects([
        {"status": 301, "location": "https://example.com/"},
        {"status": 200, "location": None},
    ]) == 1
    assert count_redirects([{"status": 200, "location": None}]) == 0
    assert count_redirects(None) == 0


def test_detailed_http_view_reports_a_tested_no_redirect_as_none_detected():
    intel = _intel(_trace(("https://example.com/", 200, None)), final_status=200)
    scan = _scan(intel)
    scan["http"]["redirects"] = {"https": intel, "http": intel}
    visible = design.unstyle(scan_nav.section_text(scan, "http"))
    # A completed check that found no redirect is not an unknown state.
    assert "HTTPS REDIRECT: None detected" in visible
    assert "REDIRECT: UNKNOWN" not in visible


def test_detailed_http_view_does_not_invent_a_location_for_the_final_response():
    intel = _intel(_trace(
        ("http://example.com", 301, "https://example.com/"),
        ("https://example.com/", 200, None),
    ), final_url="https://example.com/")
    visible = design.unstyle(scan_nav.section_text(_scan(intel), "http"))
    assert "301 Moved Permanently -> https://example.com/" in visible
    assert "200 OK -> " not in visible
    assert "no Location header" not in visible


def test_detailed_http_view_does_not_invent_a_final_observation_for_a_loop():
    intel = build_redirect_intel(
        "http://example.com",
        trace=_trace(
            ("http://example.com", 301, "https://example.com/"),
            ("https://example.com/", 302, "http://example.com"),
        ),
        final_status=None, error="redirect_loop",
    )
    visible = design.unstyle(scan_nav.section_text(_scan(intel), "http"))
    assert "HTTP REDIRECT: LOOP" in visible
    # Both real hops are evidence; the loop has no final response to report.
    assert "301 Moved Permanently -> https://example.com/" in visible
    assert "302 Found -> http://example.com" in visible
    assert "FINAL UNKNOWN" not in visible


def test_failed_chain_never_claims_a_final_destination_it_never_reached():
    # A blocked destination stays out of the transport chain, so the scanner
    # passes the last URL it really requested; it is not a final destination.
    intel = build_redirect_intel(
        "http://example.com",
        trace=_trace(("http://example.com", 301, "https://blocked.test/")),
        final_status=None, final_url="http://example.com", error="blocked_redirect",
    )
    scan = _scan(intel)
    visible = design.unstyle(scan_nav.exec_summary(scan))
    assert "COMPLETION: FAILED" in visible
    assert "FINAL DESTINATION" not in visible

    report = design.unstyle(format_host_report(scan))
    assert "HTTP REDIRECT: FAILED" in report or "HTTPS REDIRECT: FAILED" in report
    assert "301 Moved Permanently -> https://blocked.test/" in report
    assert "FINAL DESTINATION" not in report
