"""Design system: hierarchy, escaping, length and report composition."""
import re

from bot.ui import design
from bot.ui.formatting import MAX_MESSAGE, plain, render, render_pages
from bot.handlers.scan_nav import exec_summary, section_text, summary_for

ALLOWED_TAGS = {"b", "i", "code", "pre"}
TAG = re.compile(r"</?([a-z]+)[^>]*>")


def _assert_safe_html(text):
    for tag in TAG.findall(text):
        if tag not in ALLOWED_TAGS:
            raise AssertionError(f"unexpected HTML tag: {tag}")
    # No angle bracket may survive outside a tag or as an entity.
    without_tags = TAG.sub("", text)
    assert "<" not in without_tags
    assert text.count("<b>") == text.count("</b>")
    assert text.count("<i>") == text.count("</i>")
    assert text.count("<code>") == text.count("</code>")


def test_display_face_keeps_technical_values_plain():
    heading = design.display("Target Intelligence")
    assert "𝗧𝗔𝗥𝗚𝗘𝗧" in heading
    line = design.field("Host", "example.com")
    assert line == "HOST: example.com"
    assert "example.com" in plain(render(line))


def test_label_and_value_share_one_line():
    out = render("TARGET: example.com")
    assert out == "<b>TARGET:</b> <code>example.com</code>"


def test_dynamic_values_are_escaped():
    scan = {
        "host": "<script>alert(1)</script>",
        "status": "SUCCESS",
        "http": {"final_url": "https://x/<b>bad</b>", "https_status": 200},
        "coverage": {"http": "COMPLETED"},
    }
    out = render(exec_summary(scan))
    _assert_safe_html(out)
    assert "<script>" not in out
    assert "&lt;b&gt;bad&lt;/b&gt;" in out or "&lt;script&gt;" in out


def test_section_views_are_escaped_and_grouped():
    scan = {
        "host": "evil.example",
        "http": {
            "https_status": 200,
            "final_url": "https://evil.example/<script>x</script>",
            "server_header": "nginx",
        },
    }
    out = render(section_text(scan, "http"))
    _assert_safe_html(out)
    assert "HTTP / HTTPS" in design.unstyle(out).upper()
    assert "nginx" in out


def test_pages_respect_telegram_limit_and_keep_pairs():
    lines = [design.field(f"FIELD {i}", f"value-{i}") for i in range(400)]
    pages = render_pages("\n".join(lines))
    assert len(pages) > 1
    for page in pages:
        assert len(page) <= MAX_MESSAGE
        _assert_safe_html(page)
        # No page starts with an orphaned value.
        first = TAG.sub("", page).strip().split("\n")[0]
        assert ":" in first or first == "" or not first.startswith("value-")


def test_report_has_no_overview_or_reachability_field():
    scan = {
        "host": "example.com",
        "status": "SUCCESS",
        "http": {"http_status": 200, "https_status": 200},
        "dns": {"A": {"values": ["93.184.216.34"]}},
        "coverage": {"http": "COMPLETED", "tls": "NOT TESTED", "ports": "NOT TESTED"},
    }
    out = exec_summary(scan)
    upper = design.unstyle(out).upper()
    assert "INTELLIGENCE OVERVIEW" not in upper
    assert "REACHABILITY" not in upper
    assert "NOT TESTED" in upper
    assert "OK" in upper
    assert "COMPLETED" not in upper


def test_coverage_reports_ok_failed_and_untested():
    block = "\n".join(design.coverage(
        {"dns": "COMPLETED", "http": "FAILED", "ports": "NOT TESTED"}
    ))
    assert "🟢" in block and "🔴" in block and "⚪" in block
    assert "DNS: 🟢 OK" in block
    assert "COMPLETED" not in block
    assert "HTTP: 🔴 FAILED" in block
    assert "PORTS: ⚪ NOT TESTED" in block


def test_every_scan_kind_has_signature_and_footer():
    host = {"host": "example.com", "status": "SUCCESS", "coverage": {}}
    sni = {
        "hostname": "example.com", "dest_ip": "1.2.3.4",
        "handshake_success": True, "trust_status": "TLS VERIFIED",
        "cert_remaining_days": 90, "cert_not_after": "2027-01-01",
    }
    ws = {
        "endpoint": "wss://example.com/socket", "handshake_ok": True,
        "status": "SUCCESS", "status_code": 101, "latency_ms": 40,
    }
    port = {
        "host": "example.com",
        "ports": [{"port": 443, "state": "OPEN", "service": "https", "product": "nginx"}],
    }
    for kind, scan in (("HOST_SCAN", host), ("SNI_SCAN", sni), ("WS_TEST", ws), ("PORT_SCAN", port)):
        text = summary_for(kind, scan)
        assert design.BRAND in text
        assert design.SIGNATURE in text
        _assert_safe_html(render_pages(text)[0])


def test_pdf_export_is_safe_for_unicode(monkeypatch):
    from reports.reports import pdf_safe, text_to_pdf

    title = design.display("Host Intelligence")
    body = "\n".join(design.signature("Report") + [design.field("Host", "example.com")])
    assert "HOST" in pdf_safe(title)
    data = text_to_pdf(title, body)
    assert data.startswith(b"%PDF")
    assert len(data) > 500


def test_evidence_vocabulary_is_fixed():
    assert set(design.CONFIDENCE_WORDS) == {
        "CONFIRMED", "DETECTED", "POSSIBLE", "UNKNOWN",
        "NOT TESTED", "NOT APPLICABLE", "FAILED",
    }
    assert "[CONFIRMED]" in design.evidence("CONFIRMED", "Host resolved.")
    assert "CONFIRMED" in render(design.evidence("CONFIRMED", "Host resolved."))
