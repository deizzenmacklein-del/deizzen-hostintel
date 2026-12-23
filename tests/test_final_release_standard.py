"""Final release-standard regressions for DEIZZEN HOSTINTEL.

Covers the horizontal Excel host registry, clean CSV tables, PDF emoji
fallback, host classification (including unfamiliar TLDs, HTTP/HTTPS,
redirects and TLS), WISPMAN evidence accuracy, presentation consistency and
Admin Panel CSV/XLSX structure.
"""
import csv
import io
import re
import zipfile

import pytest

from bot.handlers import scan_nav
from bot.ui import host_report, presentation
from discovery.response_intel import hotspot, namespace
from reports.csv_report import (
    DISCOVERY_HEADERS,
    HOST_REGISTRY_BASE_HEADERS,
    HOST_REGISTRY_HEADERS,
    branded_csv,
    discovery_csv,
    host_scan_csv,
    image_scan_csv,
)
from reports.pdf_report import _register_font, _rich, host_scan_pdf
from reports.xlsx_report import discovery_xlsx, host_scan_xlsx


def _sample_scan(host="alpha.example"):
    return {
        "host": host, "target": host, "job_id": "SCAN-REG-1",
        "status": "SUCCESS", "timestamp": "2026-12-17T10:00:00Z",
        "started_at": "2026-12-17T10:00:00Z",
        "completed_at": "2026-12-17T10:00:04Z",
        "dns": {
            "A": {"values": ["192.0.2.1"], "ttl": 300},
            "AAAA": {"values": ["2001:db8::1"], "ttl": 300},
        },
        "http": {
            "http_status": 200, "https_status": 301,
            "final_url": "https://alpha.example/",
            "server_header": "Nginx",
            "page_title": "Alpha Portal",
            "canonical": "https://alpha.example/",
            "response_time_ms": 40,
            "redirect": {
                "redirected": True, "status": 301,
                "destination": "https://alpha.example/",
            },
            "headers": {"server": "Nginx", "content-type": "text/html"},
            "security_headers": {
                "present": ["x-frame-options"], "missing": ["content-security-policy"],
            },
            "websocket": "HTTP 101 Switching Protocols",
            "timings": {"dns_ms": 3, "tcp_ms": 9, "tls_ms": 12, "ttfb_ms": 18},
            "errors": [],
        },
        "ip": "192.0.2.1",
        "ip_intel": {
            "country": "KE", "asn": "AS64500", "org": "Example Org",
            "hosting": "Example Hosting",
        },
        "os_indicator": "Ubuntu (inferred from header)",
        "cdn": {"provider": "Cloudflare", "classification": "CONFIRMED"},
        "server_tech": {"technologies": ["nginx", "php"]},
        "subdomains": {
            "domain": "alpha.example",
            "candidates": [
                {"host": "api.alpha.example", "status": "LIVE",
                 "addresses": ["192.0.2.2"]},
            ],
        },
        "root_domain": "alpha.example",
        "errors": [],
    }


def _sheet_names(data):
    archive = zipfile.ZipFile(io.BytesIO(data))
    workbook = archive.read("xl/workbook.xml").decode("utf-8")
    return archive, re.findall(r'<sheet name="([^"]+)"', workbook)


@pytest.mark.asyncio
async def test_host_workbook_uses_horizontal_registry_and_metadata_last():
    scan = {**_sample_scan(), "subdomains": {"candidates": [
        {"host": "api.alpha.example", "status": "LIVE", "addresses": ["192.0.2.2"]},
    ]}}
    data = host_scan_xlsx(scan, job_id="SCAN-REG-1",
                          owner={"telegram_id": 8001, "username": "owner_one"})
    archive, names = _sheet_names(data)
    assert names[0] == "Overview"
    assert names[1] == "Main Host Registry"
    assert names[-1] == "Metadata"
    assert all(name.split(" ", 1)[0] for name in names)

    registry = archive.read("xl/worksheets/sheet2.xml").decode("utf-8")
    # The full baseline A-I is present in exact order as the first row.
    headers = re.findall(r'<is><t xml:space="preserve">([^<]*)</t></is>', registry)
    row_one = headers[:len(HOST_REGISTRY_HEADERS)]
    assert tuple(row_one[:9]) == tuple(HOST_REGISTRY_BASE_HEADERS)
    assert row_one[0] == "No."
    assert row_one[1] == "Host"
    assert row_one[8] == "Date"
    assert len(row_one) == 9
    # Sequential record number is stored as text with leading zero.
    assert "001" in registry
    assert ">001<" in registry or '>001' in registry
    for expected in (
        "alpha.example", "192.0.2.1", "200 OK", "Nginx",
        "Ubuntu (inferred from header)", "Cloudflare",
        "api.alpha.example", "17/12/2026",
    ):
        assert expected in registry, expected
    # Detailed technical evidence lives on the supplementary Host Details sheet.
    details = archive.read("xl/worksheets/sheet3.xml").decode("utf-8")
    for expected in (
        "301 Moved Permanently", "HTTP 101 Switching Protocols",
        "Example Hosting", "AS64500",
    ):
        assert expected in details, expected
    assert '<autoFilter ref="A1:' in registry
    assert 'state="frozen"' in registry
    assert "<cols>" in registry and 'customWidth="1"' in registry

    overview = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
    assert "Scan target" in overview
    assert "Scan ID" in overview
    assert "Scan summary" in overview

    metadata = archive.read(
        "xl/worksheets/sheet%d.xml" % len(names)
    ).decode("utf-8")
    for expected in (
        "POWERED BY DEIZZEN 001", "Prepared by: DEIZZEN",
        "Report owner", "@owner_one (ID 8001)", "Export date and time",
        "Field definitions", "SCAN-REG-1",
    ):
        assert expected in metadata, expected
    # Branding never enters the operational data rows.
    assert "POWERED BY DEIZZEN" not in registry


def _discovery_payload():
    return {
        "job_id": "SCAN-DISC-REG", "domain": "example.com",
        "status": "COMPLETED", "timestamp": "2026-12-17T09:00:00Z",
        "finished_at": "2026-12-17T09:02:00Z",
        "discovery": {
            "domain": "example.com",
            "candidates": [
                {"host": "www.example.com", "status": "LIVE",
                 "addresses": ["203.0.113.5"], "sources": ["crtsh"],
                 "priority": True, "http_status": 200},
                {"host": "api.example.com", "status": "LIVE",
                 "addresses": ["203.0.113.6"], "sources": ["dns"]},
                {"host": "old.example.com", "status": "UNRESOLVED",
                 "addresses": [], "sources": ["dns"], "error": "NXDOMAIN"},
            ],
            "rejected": [{"host": "gone.example.com", "reason": "no record"}],
        },
    }


def test_discovery_workbook_has_required_sheets_and_sequential_registry_rows():
    data = discovery_xlsx(_discovery_payload())
    archive, names = _sheet_names(data)
    assert names == [
        "Overview", "Verified Hosts", "Priority Hosts",
        "Unverified Hosts", "Rejected Hosts", "Metadata",
    ]
    overview = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
    for expected in (
        "Scan target", "Scan ID", "Scan start time",
        "Scan completion time", "Total discovered hosts",
        "Verified hosts", "Priority hosts", "Unverified hosts",
        "Rejected hosts", "Scan summary", "Scan status",
    ):
        assert expected in overview, expected
    verified = archive.read("xl/worksheets/sheet2.xml").decode("utf-8")
    assert "No." in verified and "Host" in verified
    assert "Status" in verified and "Reason" in verified
    assert "www.example.com" in verified and "api.example.com" in verified
    assert ">001<" in verified and ">002<" in verified
    priority = archive.read("xl/worksheets/sheet3.xml").decode("utf-8")
    assert "www.example.com" in priority and ">001<" in priority
    metadata = archive.read("xl/worksheets/sheet6.xml").decode("utf-8")
    for expected in (
        "POWERED BY DEIZZEN 001", "Prepared by: DEIZZEN",
        "Export date and time", "Field definitions", "SCAN-DISC-REG",
    ):
        assert expected in metadata, expected
    assert "POWERED BY DEIZZEN" not in verified


def test_csv_outputs_match_the_pdf_report_information_and_branding():
    scan = _sample_scan()
    host_data = host_scan_csv(scan, job_id="SCAN-REG-1")
    assert host_data.startswith(b"\xef\xbb\xbf")
    assert b"\r\n" in host_data
    host_text = host_data.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(host_text)))
    header = rows[0]
    assert header[0] == "Section"
    for expected in HOST_REGISTRY_HEADERS:
        assert expected in header
    assert "Field" in header and "Value" in header
    assert all(len(row) == len(header) for row in rows)
    registry = [row for row in rows[1:] if row[0] == "HOST REGISTRY"]
    assert len(registry) == 1
    assert registry[0][header.index("No.")] == "001"
    assert registry[0][header.index("Host")] == scan["host"]
    assert "DEIZZEN HOSTINTEL" in host_text
    assert "POWERED BY DEIZZEN 001" in host_text
    assert "FINAL CLASSIFICATION" in host_text
    assert "REPORT INFORMATION" in host_text
    assert not any(any(ord(ch) > 127 for ch in cell) for cell in header)

    disc_text = discovery_csv(_discovery_payload()).decode("utf-8-sig")
    disc_rows = list(csv.reader(io.StringIO(disc_text)))
    assert disc_rows[0][0] == "Section"
    dataset = [row for row in disc_rows[1:] if row[0] == "SUBDOMAIN DISCOVERY DATASET"]
    no_index = disc_rows[0].index("No.")
    host_index = disc_rows[0].index("Host")
    hosts = [row[host_index] for row in dataset]
    assert len(hosts) == len(set(hosts))
    assert [row[no_index] for row in dataset] == [
        "%03d" % i for i in range(1, len(dataset) + 1)
    ]
    assert "www.example.com" in hosts and "gone.example.com" in hosts
    assert "DEIZZEN HOSTINTEL" in disc_text

    image_text = image_scan_csv({
        "image_scan_id": "IMG-REG-1", "filename": "shot, one.png",
        "status": "COMPLETED",
        "targets": [{
            "target_number": 1, "normalized": "api.example.com",
            "original": "api.example.com", "host_type": "subdomain",
            "root_domain": "example.com", "selected": True,
        }],
        "links": [{
            "kind": "HOST_SCAN", "reference": "SCAN-REG-1",
            "target": "api.example.com", "status": "COMPLETED",
            "created_at": "2026-12-17T10:00:00Z",
        }],
    }).decode("utf-8-sig")
    image_rows = list(csv.reader(io.StringIO(image_text)))
    assert image_rows[0][0] == "Section"
    assert len(image_rows) > 3
    assert all(len(row) == len(image_rows[0]) for row in image_rows)
    joined = "\n".join(",".join(row) for row in image_rows)
    assert "api.example.com" in joined
    assert "HOST INVESTIGATION" in joined
    assert "DEIZZEN HOSTINTEL" in image_text

    # Generic helper also keeps exact escaping and a single header row.
    clean = branded_csv([(
        "Section", ["👤 User", "📊 Status", "📝 Note"],
        [["a, b", "✅ ACTIVE", 'quoted "value"']],
    )]).decode("utf-8-sig")
    clean_rows = list(csv.reader(io.StringIO(clean)))
    assert clean_rows[0] == ["User", "Status", "Note"]
    assert clean_rows[1] == ["a, b", "ACTIVE", 'quoted "value"']
    assert "DOCUMENT INFORMATION" not in clean


def test_pdf_renders_supported_emoji_and_safe_fallback_for_missing_icons():
    _register_font()
    markup = _rich("📤 Export CSV · ✅ Verified 🔒 TLS")
    assert "Export CSV" in markup and "Verified" in markup
    assert "📤" not in markup
    assert ">-<" not in markup
    assert "NotoEmoji" in markup
    assert "🔒" in markup
    data = host_scan_pdf(_sample_scan(), job_id="SCAN-PDF-REG",
                         owner={"telegram_id": 8001, "username": "owner_one"})
    assert data.startswith(b"%PDF")
    assert b"NotoEmoji" in data
    for expected in (
        b"DEIZZEN HOSTINTEL", b"POWERED BY DEIZZEN 001",
        b"Prepared by: DEIZZEN", b"SCAN-PDF-REG", b"alpha.example",
        b"HTTP / HTTPS", b"TLS", b"SECURITY",
    ):
        assert expected in data, expected


def test_unfamiliar_public_tlds_are_not_classified_dead():
    for host in (
        "shop.example.africa", "portal.example.co.ke", "mail.example.net",
        "cdn.example.xyz", "service.example.technology",
    ):
        assert namespace.namespace_for(host, ["203.0.113.10"], None) == namespace.PUBLIC
        resolved = {
            "host": host, "status": "SUCCESS", "dns": {"A": {"values": ["203.0.113.10"]}},
            "http": {}, "ip": "203.0.113.10",
            "namespace": namespace.PUBLIC,
            "dns_state": {"state": "DNS_APP_UNAVAILABLE", "flags": {}},
        }
        assert scan_nav.host_classification(resolved) == scan_nav.HOST_DNS_ONLY
        assert scan_nav.host_is_dead(resolved) is False
        reachable = {**resolved, "http": {"https_status": 200}}
        assert scan_nav.host_classification(reachable) == scan_nav.HOST_WORKING
        # A public NXDOMAIN without independent resolver confirmation is not DEAD.
        unknown = {
            "host": host, "status": "PARTIAL", "dns": {"A": {"error": "NXDOMAIN"}},
            "http": {}, "namespace": namespace.PUBLIC_NXDOMAIN,
            "dns_state": {"state": "DNS_NOT_CONFIGURED", "flags": {}},
        }
        assert scan_nav.host_is_dead(unknown) is False
    # Local hotspot names remain inconclusive, never dead or rejected.
    for host in ("knet.spot", "login.wifi"):
        local = {
            "host": host, "status": "PARTIAL", "dns": {"A": {"error": "NXDOMAIN"}},
            "http": {}, "namespace": namespace.LOCAL,
            "dns_state": {"state": "DNS_NOT_CONFIGURED", "flags": {}},
        }
        assert scan_nav.host_classification(local) == scan_nav.HOST_INCONCLUSIVE
        assert scan_nav.host_is_dead(local) is False


def test_http_https_redirect_tls_and_dead_states_are_distinct():
    https_only = {
        "host": "alpha.example", "status": "SUCCESS",
        "http": {"https_status": 200}, "dns": {},
    }
    assert scan_nav.host_classification(https_only) == scan_nav.HOST_WORKING
    assert scan_nav.host_state_line(https_only).endswith("LIVE")

    redirect = {
        "host": "alpha.example", "status": "SUCCESS", "dns": {},
        "http": {"https_status": 200, "redirects": {
            "https": {"redirected": True, "completion": "COMPLETE"},
        }},
    }
    assert scan_nav.host_classification(redirect) == scan_nav.HOST_WORKING
    assert "REDIRECTED" in scan_nav.host_state_line(redirect)

    http_error = {
        "host": "alpha.example", "status": "SUCCESS",
        "http": {"http_status": 404}, "dns": {},
    }
    assert scan_nav.host_classification(http_error) == scan_nav.HOST_WORKING
    assert "HTTP_ERROR" in scan_nav.host_state_line(http_error)
    assert scan_nav.host_is_dead(http_error) is False

    dns_only = {
        "host": "alpha.example", "status": "SUCCESS", "dns": {},
        "http": {}, "dns_state": {"state": "DNS_AVAILABLE", "flags": {}},
    }
    assert scan_nav.host_classification(dns_only) == scan_nav.HOST_DNS_ONLY
    assert scan_nav.host_is_dead(dns_only) is False

    dead = {
        "host": "gone.example", "status": "SUCCESS", "http": {}, "ip": None,
        "dns": {
            "A": {"error": "NXDOMAIN"},
            "resolver_comparison": {"results": [
                {"resolver": "google", "error": "NXDOMAIN"},
                {"resolver": "cloudflare", "error": "NXDOMAIN"},
            ]},
        },
        "namespace": namespace.PUBLIC_NXDOMAIN,
    }
    assert scan_nav.host_is_dead(dead) is True

    # TLS problems are reported separately from DNS failure.
    base = {**_sample_scan(), "certificate_status": "VALID",
            "tls_verification": "VERIFIED",
            "cert_not_before": "2026-01-01T00:00:00Z",
            "cert_not_after": "2027-01-01T00:00:00Z",
            "cert_issuer": "Test CA"}
    expired = {**base, "certificate_status": "CERTIFICATE EXPIRED",
               "cert_not_after": "2020-01-01T00:00:00Z",
               "cert_issuer": "Test CA"}
    state = host_report.certificate_state(expired)
    assert state["state"] == host_report.CERT_EXPIRED
    mismatch = {**base, "certificate_status": "HOSTNAME MISMATCH"}
    assert host_report.certificate_state(mismatch)["state"] == host_report.CERT_HOSTNAME_MISMATCH
    assert host_report.certificate_state(base)["state"] == host_report.CERT_VALID
    assert host_report.certificate_state({})["state"] == host_report.CERT_UNAVAILABLE


@pytest.mark.asyncio
async def test_wispman_evidence_is_never_claimed_from_a_generic_response():
    calls = []

    async def fake_fetch(url, trace=None):
        class Response:
            status_code = 200
            url = "https://wispman.africa/"
            text = "<title>WISPMAN - Member Panel</title>hotspot billing"
            content = text.encode("utf-8")
            headers = {"content-type": "text/html", "server": "Apache"}
        return Response(), [url], None

    result = await hotspot.investigate("knet.spot", fetch=fake_fetch)
    assert result["provider"] == "WISPMAN"
    assert result["correlated"] is False
    assert result["status"] == "PROVIDERS REACHABLE · CORRELATION UNCONFIRMED"
    assert all(item["relation"] != hotspot.REFERENCES_TARGET
               for item in result["domains"])

    generic = hotspot._relation(
        "WISPMAN - Member Panel", "hotspot billing", "https://wispman.africa/",
        "knet.spot", True,
    )
    assert generic != hotspot.REFERENCES_TARGET
    assert generic in (hotspot.PLATFORM_SIGNAL, hotspot.NO_CORRELATION)

    scan = {
        "host": "knet.spot", "namespace": namespace.LOCAL,
        "provider_intel": result,
    }
    rows, available = host_report.hotspot_rows(scan)
    assert available is True
    text = "\n".join(str(value) for _kind, _label, value in rows)
    assert "CORRELATED WITH TARGET" not in text
    assert "not confirmed" in text.lower() or "not proof" in text.lower()
    assert "WISPMAN" in text


def test_shared_presentation_vocabulary_and_status_labels():
    for status in (
        "SUCCESS", "COMPLETED", "FAILED", "INCONCLUSIVE", "PARTIAL",
        "RUNNING", "NOT TESTED", "REDIRECTED", "REACHABLE", "CANCELLED",
        "UNKNOWN",
    ):
        label = presentation.status_label(status)
        assert label and not label.startswith("ℹ️")
        assert label.split(" ", 1)[0]
    assert presentation.status_label("COMPLETED") == "✅ SUCCESSFUL"
    assert presentation.status_label("NOT TESTED") == "➖ NOT TESTED"
    assert presentation.status_label("FAILED") == "❌ FAILED"


@pytest.mark.asyncio
async def test_admin_export_csv_is_clean_and_xlsx_has_meaningful_sheets():
    from database.db import get_db, now_iso
    from reports.admin_export import build_admin_export

    db = await get_db()
    now = now_iso()
    await db.insert("users", {
        "telegram_id": 8123, "username": "clean_export_user",
        "display_name": "Clean Export User", "state": "APPROVED",
        "created_at": now, "updated_at": now,
    })
    doc, filename = await build_admin_export("users", "all", "csv")
    assert filename == "admin-users-all.csv"
    text = bytes(doc).decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0][0] == "ID"
    assert "Telegram ID" in rows[0] and "Username" in rows[0]
    assert "State" in rows[0]
    assert "DOCUMENT INFORMATION" not in text
    assert "POWERED BY DEIZZEN" not in text
    assert "clean_export_user" in text
    assert all(len(row) == len(rows[0]) for row in rows[1:])

    xdoc, xfilename = await build_admin_export("users", "all", "xlsx")
    assert xfilename == "admin-users-all.xlsx"
    archive, names = _sheet_names(bytes(xdoc))
    assert names[0] == "Overview"
    assert names[-1] == "Metadata"
    assert any("Users" in name for name in names[1:-1])
    metadata = archive.read(
        "xl/worksheets/sheet%d.xml" % len(names)
    ).decode("utf-8")
    assert "POWERED BY DEIZZEN 001" in metadata
    assert "Prepared by: DEIZZEN" in metadata
    assert "Field definitions" in metadata

    for fmt in ("pdf", "txt"):
        with pytest.raises(ValueError):
            await build_admin_export("users", "all", fmt)
