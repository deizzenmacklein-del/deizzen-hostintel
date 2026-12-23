"""Regression tests for the production defect corrections.

These tests use real rendered Telegram text and real generated PDF / XLSX /
CSV bytes.  They check the single classification source, the Image Scanner
discovery dashboard, compact registry structure, report order and delivery
ordering.
"""
import csv
import html
import io
import re
import zipfile

import pytest

from bot.handlers import discover_ops, start
from bot.ui import design, discovery_view
from bot.ui.formatting import render
from reports.csv_report import (
    DISCOVERY_HEADERS,
    HOST_REGISTRY_BASE_HEADERS,
    HOST_REGISTRY_HEADERS,
    discovery_csv,
    host_scan_csv,
)
from reports.pdf_report import host_scan_pdf
from reports.xlsx_report import discovery_xlsx, host_scan_xlsx


def _candidate(host, status="LIVE", **extra):
    row = {
        "host": host,
        "status": status,
        "addresses": ["203.0.113.10"] if status == "LIVE" else [],
        "source": "certificate transparency",
        "sources": ["certificate transparency"],
        "kind": "discovered",
        "priority": False,
        "level": 1,
        "discovered_at": "2026-12-17T09:00:00+00:00",
        "observed_at": "2026-12-17T09:00:05+00:00",
        "http": {"responded": status == "LIVE", "attempts": []},
    }
    if status == "LIVE":
        row["http"]["attempts"] = [{
            "scheme": "https", "status": 200,
            "url": "https://" + host, "final_url": "https://" + host + "/",
            "error": None,
        }]
    row.update(extra)
    return row


def _lipanet_payload():
    candidates = [
        _candidate("app.lipanet.top", priority=True,
                   priority_evidence={"reason": "Priority rule matched and HTTPS 200 OK"}),
        _candidate("www.lipanet.top"),
        _candidate("api.lipanet.top", status="UNVERIFIED", http={
            "responded": False, "attempts": [{
                "scheme": "https", "status": None, "url": "https://api.lipanet.top",
                "error": "timeout",
            }],
        }),
        _candidate("old.lipanet.top", status="UNRESOLVED", error="nxdomain"),
        _candidate("gone.lipanet.top", status="UNRESOLVED", error="nxdomain"),
        _candidate("dev.lipanet.top", status="UNRESOLVED", error="nxdomain"),
        _candidate("staging.lipanet.top", status="UNRESOLVED", error="nxdomain"),
        _candidate("cdn.lipanet.top", status="UNRESOLVED", error="nxdomain"),
        _candidate("mail.lipanet.top", status="UNRESOLVED", error="nxdomain"),
    ]
    return {
        "job_id": "SCAN-lipanet", "domain": "lipanet.top", "status": "COMPLETED",
        "timestamp": "2026-12-17T09:00:00Z", "finished_at": "2026-12-17T09:01:00Z",
        "origin": {"origin": "image", "image_scan_id": "IMG-abc12345"},
        "discovery": {
            "domain": "lipanet.top", "registrable_domain": "lipanet.top",
            "candidates": candidates,
        },
    }


def _plain(text):
    return html.unescape(re.sub(r"<[^>]+>", "", str(text)))


def test_user_panel_identity_labels_and_single_branding_footer():
    text = design.unstyle(_plain(start.panel_text(
        False, contact_link="https://t.me/admin",
        user_identity={"telegram_id": 1001, "username": "owner", "state": "APPROVED"},
        stats={"host_scans": 1, "discoveries": 2, "image_scans": 3, "reports": 4},
    )))
    for expected in (
        "👑 Project Owner", "🛠️ Developed by", "🆔 TELEGRAM ID",
        "👤 USERNAME", "🔐 ACCOUNT STATE", "📊 ACTIVITY",
    ):
        assert expected in text, expected
    assert text.count("POWERED BY DEIZZEN 001") == 1


def test_image_discovery_dashboard_menu_and_host_report_use_one_classification():
    payload = _lipanet_payload()
    counts = discovery_view._counts(payload)
    assert counts["candidates"] == 9
    # Priority is a verified host, so it is included in Verified and Priority.
    assert counts["verified"] == 2
    assert counts["priority"] == 1
    assert counts["unverified"] == 1
    assert counts["rejected"] == 6
    # Every category list agrees with the summary counters.
    assert len(discovery_view.category_rows(payload, discovery_view.VERIFIED)) == counts["verified"]
    assert len(discovery_view.category_rows(payload, discovery_view.PRIORITY)) == counts["priority"]
    assert len(discovery_view.category_rows(payload, discovery_view.UNVERIFIED)) == counts["unverified"]
    assert len(discovery_view.category_rows(payload, discovery_view.REJECTED)) == counts["rejected"]

    dashboard = design.unstyle(discovery_view.image_dashboard(payload))
    for expected in (
        "🔎 SUBDOMAIN DISCOVERY", "🎯 TARGET: lipanet.top",
        "📊 DISCOVERY SUMMARY", "🔢 TOTAL CHECKED: 9",
        "✅ VERIFIED: 2", "⭐ PRIORITY: 1", "⚠️ UNVERIFIED: 1", "❌ REJECTED: 6",
    ):
        assert expected in dashboard, expected

    menu = discover_ops._dashboard_menu(payload)
    labels = [button.text for row in menu.inline_keyboard for button in row]
    callbacks = [button.callback_data for row in menu.inline_keyboard for button in row]
    assert "✅ Verified (2)" in labels
    assert "⭐ Priority (1)" in labels
    assert "⚠️ Unverified (1)" in labels
    assert "❌ Rejected (6)" in labels
    assert "📥 Download Verified" in labels and "📥 Download Priority" in labels
    assert "⬅️ Back to Image Scanner" in labels and "🏠 Main Dashboard" in labels
    assert "image:results:IMG-abc12345" in callbacks

    number = next(
        n for n, item in discovery_view.numbered_candidates(payload)
        if item.get("host") == "app.lipanet.top"
    )
    report = design.unstyle(discovery_view.candidate_full_report(payload, number))
    assert "QUALIFIED PRIORITY · verified" in report
    assert "HTTPS STATUS: 200 OK" in report
    assert "VERIFICATION REASON: Priority rule matched and HTTPS 200 OK" in report
    assert "VERIFIED BY REAL HTTP/HTTPS EVIDENCE" not in report
    for heading in (
        "HOST IDENTITY", "IP AND DNS", "HTTP AND HTTPS", "HTTP ATTEMPTS",
        "HOSTING AND INFRASTRUCTURE", "TLS AND WEBSOCKET",
        "REGISTRATION AND DISCOVERY EVIDENCE", "FINAL CLASSIFICATION",
        "INVESTIGATION ENGINES", "DIAGNOSTICS", "POWERED BY DEIZZEN 001",
    ):
        assert heading in report, heading

    # Downloads use the same counts and concise category rows.
    csv_text = discovery_csv(payload).decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert rows[0][0] == "Section"
    assert all(header in rows[0] for header in DISCOVERY_HEADERS)
    dataset = [row for row in rows[1:] if row[0] == "SUBDOMAIN DISCOVERY DATASET"]
    assert len(dataset) == 9
    assert any(row[0] == "REPORT INFORMATION" and "DEIZZEN HOSTINTEL" in row for row in rows[1:])
    assert list(HOST_REGISTRY_BASE_HEADERS) == [
        "No.", "Host", "IP", "HTTP", "Server",
        "System", "CDN", "Subdomains", "Date",
    ]
    assert list(HOST_REGISTRY_HEADERS) == list(HOST_REGISTRY_BASE_HEADERS)


def test_rejected_host_report_does_not_claim_verification_and_menu_hides_downloads():
    payload = _lipanet_payload()
    payload["discovery"]["candidates"] = [
        _candidate("old.lipanet.top", status="UNRESOLVED", error="nxdomain"),
    ]
    number = next(iter(discovery_view.numbered_candidates(payload)))[0]
    report = design.unstyle(discovery_view.candidate_full_report(payload, number))
    assert "REJECTED · no DNS record" in report
    assert "VERIFIED BY REAL HTTP/HTTPS EVIDENCE" not in report
    assert "DNS negative answer: nxdomain" in report
    labels = [
        button.text for row in discover_ops._dashboard_menu(payload).inline_keyboard
        for button in row
    ]
    assert not any(label.startswith("📥 Download") for label in labels)


def test_redirect_count_and_hops_distinguish_final_200_from_redirect():
    payload = _lipanet_payload()
    payload["discovery"]["candidates"] = [
        _candidate("app.lipanet.top", priority=True, http={
            "responded": True,
            "attempts": [{
                "scheme": "https", "status": 200,
                "url": "https://app.lipanet.top/",
                "final_url": "https://app.lipanet.top/",
                "error": None,
                "redirects": [{
                    "url": "https://app.lipanet.top/", "status": 200,
                    "location": None,
                }],
            }],
        }),
    ]
    number = next(iter(discovery_view.numbered_candidates(payload)))[0]
    text = design.unstyle(discovery_view.candidate_full_report(payload, number))
    assert "HTTPS REDIRECT COUNT: 0" in text
    assert "No redirect occurred" in text
    assert "final response is not a redirect hop" in text
    assert "hop 200" not in text.lower()
    assert "final response 200 OK" in text

    # A real 301 hop followed by 200 counts one redirect, not two hops.
    payload["discovery"]["candidates"][0]["http"]["attempts"][0]["redirects"] = [
        {"url": "https://app.lipanet.top/", "status": 301,
         "location": "https://app.lipanet.top/home"},
        {"url": "https://app.lipanet.top/home", "status": 200, "location": None},
    ]
    text = design.unstyle(discovery_view.candidate_full_report(payload, number))
    assert "HTTPS REDIRECT COUNT: 1" in text
    assert "redirect hop 301 -> https://app.lipanet.top/home" in text
    assert "final response 200 OK" in text


def _sample_scan():
    host = "app.lipanet.top"
    return {
        "host": host, "target": host, "job_id": "SCAN-PDF-1",
        "status": "SUCCESS", "timestamp": "2026-12-17T10:00:00Z",
        "started_at": "2026-12-17T10:00:00Z",
        "completed_at": "2026-12-17T10:00:04Z",
        "dns": {
            "A": {"values": ["192.0.2.1"], "ttl": 300},
            "AAAA": {"values": ["2001:db8::1"], "ttl": 300},
        },
        "http": {
            "http_status": 200, "https_status": 200,
            "final_url": "https://" + host + "/",
            "server_header": "nginx", "page_title": "Lipanet App",
            "canonical": "https://" + host + "/", "response_time_ms": 40,
            "headers": {"server": "nginx", "content-type": "text/html"},
            "security_headers": {
                "present": ["x-frame-options"],
                "missing": ["content-security-policy"],
            },
            "websocket": "Not Tested", "timings": {"ttfb_ms": 18}, "errors": [],
        },
        "ip": "192.0.2.1",
        "ip_intel": {
            "country": "KE", "asn": "AS64500", "org": "Example Org",
            "hosting": "Example Hosting",
        },
        "os_indicator": "Ubuntu (inferred from header)",
        "cdn": {"provider": "Cloudflare", "classification": "CONFIRMED"},
        "server_tech": {"technologies": ["nginx", "php"]},
        "subdomains": {"domain": host, "candidates": [{
            "host": "api." + host, "status": "LIVE", "addresses": ["192.0.2.2"],
        }]},
        "root_domain": host,
        "errors": [],
    }


def test_host_pdf_order_at_end_information_and_compact_registry():
    scan = _sample_scan()
    data = host_scan_pdf(scan, job_id="SCAN-PDF-1",
                         owner={"telegram_id": 8001, "username": "owner_one"})
    assert data.startswith(b"%PDF")
    # pageCompression=0 leaves text commands available for order inspection.
    text = data.decode("latin-1")
    positions = {
        "title": text.find("HOST INTELLIGENCE REPORT"),
        "executive": text.find("EXECUTIVE SUMMARY"),
        "host_identity": text.find("HOST & DOMAIN SUMMARY"),
        "http": text.find("HTTP / HTTPS"),
        "redirect": text.find("REDIRECT INTELLIGENCE"),
        "hosting": text.find("IP & HOSTING"),
        "tls": text.find("TLS & CERTIFICATES"),
        "security": text.find("SECURITY"),
        "subdomain": text.find("SUBDOMAIN DISCOVERY"),
        "diagnostic": text.find("12. PERFORMANCE"),
        "final": text.find("FINAL CLASSIFICATION & CONCLUSION"),
        "report_info": text.find("REPORT INFORMATION"),
        "powered": text.rfind("POWERED BY DEIZZEN 001"),
    }
    assert all(value >= 0 for value in positions.values()), positions
    assert (
        positions["title"] < positions["executive"] < positions["host_identity"]
        < positions["http"] < positions["redirect"] < positions["hosting"]
        < positions["tls"] < positions["security"] < positions["subdomain"]
        < positions["diagnostic"] < positions["final"]
        < positions["report_info"] < positions["powered"]
    ), positions
    for header in ("No.", "Host", "IP", "HTTP", "Server", "System", "CDN", "Date"):
        assert header in text
    # Report information uses configured branding and is never at the start.
    assert "DEIZZEN HOSTINTEL" in text
    assert "REPORT OWNER" in text and "@owner_one" in text and "8001" in text


def test_generated_host_xlsx_structured_inventory_and_subdomain_rows():
    scan = _sample_scan()
    long_subdomain = "a-very-long-discovered-subdomain-name-for-readability." + scan["host"]
    scan["subdomains"]["candidates"].append({
        "host": long_subdomain, "status": "LIVE", "addresses": ["192.0.2.3"],
    })
    data = host_scan_xlsx(scan, job_id="SCAN-XLSX-1",
                          owner={"telegram_id": 8001, "username": "owner_one"})
    archive = zipfile.ZipFile(io.BytesIO(data))
    workbook = archive.read("xl/workbook.xml").decode("utf-8")
    names = re.findall(r'<sheet name="([^"]+)"', workbook)
    assert names[0] == "Scan Summary"
    assert names[1] == "Host Inventory"
    assert "Subdomain Inventory" in names
    assert "Host Details" not in names
    assert "Findings" not in names
    assert names[-1] == "Metadata"
    hosts = archive.read(
        "xl/worksheets/sheet%d.xml" % (names.index("Host Inventory") + 1)
    ).decode("utf-8")
    headers = re.findall(r'<is><t xml:space="preserve">([^<]*)</t></is>', hosts)
    assert headers[:10] == [
        "No.", "Hostname", "IP Address", "Record Type", "HTTP Status",
        "HTTPS Status", "Server", "Web Technology", "Classification",
        "Verification Status",
    ]
    assert ">001<" in hosts and ">003<" in hosts
    assert "api." + scan["host"] in hosts
    assert long_subdomain in hosts
    assert '<autoFilter ref="A1:J4"/>' in hosts
    assert 'state="frozen"' in hosts
    assert "wrapText" in archive.read("xl/styles.xml").decode("utf-8")
    subdomains = archive.read(
        "xl/worksheets/sheet%d.xml" % (names.index("Subdomain Inventory") + 1)
    ).decode("utf-8")
    assert "Subdomain" in subdomains and "Parent Domain" in subdomains
    assert "api." + scan["host"] in subdomains and long_subdomain in subdomains
    metadata = archive.read("xl/worksheets/sheet%d.xml" % len(names)).decode("utf-8")
    assert "Host Inventory" in metadata
    assert "Subdomain Inventory" in metadata


def test_generated_discovery_xlsx_keeps_six_sheets_and_compact_rows():
    payload = _lipanet_payload()
    data = discovery_xlsx(payload)
    archive = zipfile.ZipFile(io.BytesIO(data))
    workbook = archive.read("xl/workbook.xml").decode("utf-8")
    names = re.findall(r'<sheet name="([^"]+)"', workbook)
    assert names == [
        "Overview", "Verified Hosts", "Priority Hosts",
        "Unverified Hosts", "Rejected Hosts", "Metadata",
    ]
    verified = archive.read("xl/worksheets/sheet2.xml").decode("utf-8")
    assert ">Host<" in verified and "Host / Domain" not in verified
    assert "app.lipanet.top" in verified and "www.lipanet.top" in verified
    assert ">001<" in verified and ">002<" in verified
    priority = archive.read("xl/worksheets/sheet3.xml").decode("utf-8")
    assert "app.lipanet.top" in priority and ">001<" in priority
    rejected = archive.read("xl/worksheets/sheet5.xml").decode("utf-8")
    assert "old.lipanet.top" in rejected and ">001<" in rejected


@pytest.mark.asyncio
async def test_discovery_export_handler_orders_info_document_and_controls(monkeypatch):
    import bot.report_export as report_export
    import bot.user_identity as user_identity
    payload = _lipanet_payload()
    cached = {"kind": "DISCOVERY", "user_id": 1001, "result": payload}
    events = []

    class Msg:
        async def reply_text(self, text, **kwargs):
            events.append(("info", text, kwargs))
            return self

        async def reply_document(self, **kwargs):
            events.append(("document", kwargs))
            return self

    class Query:
        from_user = type("User", (), {"id": 1001})()
        message = Msg()

    async def fake_get_scan(job_id):
        return cached

    async def fake_load_scan(job_id):
        return cached

    async def fake_identity(tg_id):
        return {"telegram_id": tg_id, "username": "owner"}

    async def fake_export(payload_arg, fmt, **kwargs):
        return b"fake-document", "SCAN-lipanet.xlsx"

    monkeypatch.setattr("bot.scan_cache.get_scan", lambda job_id: cached)
    monkeypatch.setattr("bot.scan_cache.load_scan", fake_load_scan)
    monkeypatch.setattr(user_identity, "get_user_identity", fake_identity)
    monkeypatch.setattr(report_export, "build_discovery_export", fake_export)
    await discover_ops.handle_discovery_callback(
        Query(), None, 1001, "dscan:SCAN-lipanet:export:xlsx",
    )
    assert [event[0] for event in events] == ["info", "document"]
    assert "DISCOVERY REPORT READY" in design.unstyle(_plain(events[0][1]))
    doc = events[1][1]
    assert doc["document"] == b"fake-document"
    assert doc["filename"] == "SCAN-lipanet.xlsx"
    # Related controls are attached to the document itself, not sent before it.
    labels = [
        button.text
        for row in doc["reply_markup"].inline_keyboard for button in row
    ]
    assert any("Verified" in label for label in labels)
    assert any("Main Dashboard" in label for label in labels)


@pytest.mark.asyncio
async def test_delivery_helper_sends_info_then_document_with_controls():
    events = []

    class Message:
        async def reply_text(self, text, **kwargs):
            events.append(("info", text, kwargs))
            return self

        async def reply_document(self, **kwargs):
            events.append(("document", kwargs))
            return self

    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    markup = InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back", callback_data="x")]])
    from bot.ui.delivery import send_document_with_controls
    await send_document_with_controls(
        Message(), b"file-bytes", "report.pdf", controls=markup,
        info_text="📥 Report Download\n📄 Report reference: SCAN-1",
    )
    assert [event[0] for event in events] == ["info", "document"]
    assert events[1][1]["reply_markup"] is markup
    assert events[1][1]["document"] == b"file-bytes"
