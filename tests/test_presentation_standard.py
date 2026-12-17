"""Tests for the permanent user-facing presentation standard."""
from bot.ui import design, presentation
from bot.ui.formatting import plain


def visible(value):
    return design.unstyle(plain(value))


def test_standard_section_vocabulary_and_status_labels():
    for key in (
        "overview", "target", "statistics", "dns", "ip", "hosting", "tls",
        "http", "server", "cdn", "discovery", "security", "limitations",
        "metadata", "reports", "history", "warning", "failure", "success",
        "access",
    ):
        assert presentation.SECTION_EMOJI[key]
    assert presentation.status_label("SUCCESSFUL") == "✅ SUCCESSFUL"
    assert presentation.status_label("FAILED") == "❌ FAILED"
    assert presentation.status_label("INCONCLUSIVE") == "⚠️ INCONCLUSIVE"
    assert presentation.status_label("BLOCKED") == "🚫 BLOCKED"
    assert presentation.status_label("PENDING") == "⏳ PENDING"
    assert presentation.status_label("NOT TESTED") == "➖ NOT TESTED"
    assert presentation.status_label("REDIRECTED") == "🔄 REDIRECTED"
    assert presentation.status_label("REACHABLE") == "🌐 REACHABLE"
    heading = visible(presentation.section_heading("dns", "DNS Intelligence"))
    assert "📡" in heading and "DNS INTELLIGENCE" in heading


def test_truncate_label_keeps_identifying_start():
    label = "🖥️ very-long-hostname-that-needs-trimming.example.com · COMPLETED"
    trimmed = presentation.truncate_label(label, 30)
    assert len(trimmed) <= 30
    assert trimmed.startswith("🖥️ very-long-hostname")
    assert trimmed.endswith("…")


def test_admin_export_message_uses_actual_metadata_only():
    meta = {
        "section": "users", "view": "all", "format": "xlsx",
        "records": 245, "worksheets": ["Overview", "All Users", "Metadata"],
        "generated_at": "2026-12-17T10:00:00+00:00", "range_key": "all",
    }
    text = visible(presentation.admin_export_message(meta))
    assert "EXCEL EXPORT COMPLETED" in text
    assert "User Management" in text
    assert "245" in text
    assert "Overview, All Users, Metadata" in text
    assert "2026-12-17T10:00:00+00:00" in text
    assert "COMPLETED" in text
    csv_text = visible(presentation.admin_export_message({
        "section": "sources", "view": "all", "format": "csv",
        "records": 7, "worksheets": ["Sources"], "generated_at": "2026-12-17T10:00:00+00:00",
    }))
    assert "CSV EXPORT COMPLETED" in csv_text
    assert "Source Registry" in csv_text
    assert "Worksheets" not in csv_text


def test_host_full_report_keeps_standard_sections_and_emojis():
    from bot.ui.host_report import full_report_text

    scan = {
        "host": "example.com", "target": "example.com", "status": "SUCCESS",
        "timestamp": "2026-12-17T10:00:00+00:00",
        "dns": {"A": {"values": ["203.0.113.10"], "error": None}},
        "ip": "203.0.113.10", "ip_intel": {},
        "http": {"http_status": 200, "https_status": 200,
                 "final_url": "https://example.com/", "errors": []},
        "server_tech": {}, "cdn": {}, "tls": {}, "errors": [],
    }
    text = visible(full_report_text(scan))
    assert "📄 FULL HOST INTELLIGENCE REPORT" in text
    assert "🌐 1. HOST & DOMAIN SUMMARY" in text
    assert "🧭 2. DNS & DOMAIN DETAILS" in text
    assert "SCAN TIME" in text
    # A section with no real evidence is labelled inconclusive, not completed.
    assert "🔐 6. TLS & CERTIFICATES" in text
    assert "UNABLE TO VERIFY" in text
