"""Structured host workbook regressions for DEIZZEN HOSTINTEL Excel exports.

The workbook must use one row per host or subdomain candidate and one column
per property.  These tests read the real generated XLSX XML, not a text dump.
"""
import csv
import io
import re
import xml.etree.ElementTree as ET
import zipfile

import pytest

from bot.ui.discovery_view import candidate_category
from reports.csv_report import host_scan_csv
from reports.inventory_counts import count_inventory_records, host_scan_counts
from reports.pdf_report import host_scan_pdf
from reports.report_model import host_report_model
from reports.xlsx_report import (
    HOST_INVENTORY_HEADERS,
    PRIORITY_HOST_HEADERS,
    REJECTED_HOST_HEADERS,
    SUBDOMAIN_INVENTORY_HEADERS,
    VERIFIED_HOST_HEADERS,
    host_scan_xlsx,
)

NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}


def _book(data):
    archive = zipfile.ZipFile(io.BytesIO(data))
    assert archive.testzip() is None
    workbook = archive.read("xl/workbook.xml").decode("utf-8")
    names = [
        name.replace("&amp;", "&")
        for name in re.findall(r'<sheet name="([^"]+)"', workbook)
    ]
    return archive, names


def _sheet_xml(archive, names, title):
    return archive.read(
        "xl/worksheets/sheet%d.xml" % (names.index(title) + 1)
    ).decode("utf-8")


def _rows(xml):
    root = ET.fromstring(xml)
    parsed = []
    for row in root.findall(".//m:sheetData/m:row", NS):
        cells = {}
        for cell in row.findall("m:c", NS):
            ref = cell.get("r") or ""
            letters = re.match(r"[A-Z]+", ref).group(0)
            index = 0
            for char in letters:
                index = index * 26 + (ord(char) - 64)
            index -= 1
            inline = cell.find("m:is/m:t", NS)
            value = cell.find("m:v", NS)
            if inline is not None:
                cells[index] = inline.text or ""
            elif value is not None:
                text = value.text or ""
                try:
                    cells[index] = int(text) if re.fullmatch(r"-?\d+", text) else float(text)
                except ValueError:
                    cells[index] = text
            else:
                cells[index] = ""
        if cells:
            parsed.append([cells.get(i, "") for i in range(max(cells) + 1)])
    return parsed


def _table(archive, names, title):
    rows = _rows(_sheet_xml(archive, names, title))
    assert rows, title
    header = rows[0]
    records = []
    for row in rows[1:]:
        assert len(row) == len(header), (title, row)
        records.append(dict(zip(header, row)))
    return header, records


def _summary(archive, names):
    header, records = _table(archive, names, "Scan Summary")
    assert header == ["Field", "Value"]
    return {record["Field"]: record["Value"] for record in records}


def _pinnovatech_scan():
    candidates = []
    for index in range(1, 25):
        candidate = {
            "host": "sub%d.pinnovatech.net" % index,
            "status": "UNVERIFIED",
            "addresses": ["198.51.100.%d" % index],
            "priority": False,
            "http": {"responded": False},
            "sources": ["candidate pattern"],
        }
        if index <= 2:
            candidate["http"]["attempts"] = [{
                "scheme": "https", "status": None,
                "error": "timeout",
            }]
        candidates.append(candidate)
    return {
        "host": "pinnovatech.net",
        "target": "pinnovatech.net",
        "job_id": "SCAN-83ece0a9db",
        "status": "PARTIAL",
        "started_at": "2026-12-23T14:38:00Z",
        "completed_at": "2026-12-23T14:38:00Z",
        "namespace": "PUBLIC DNS \u00b7 NXDOMAIN",
        "namespace_note": "A public resolver returned NXDOMAIN for this name.",
        "dns": {
            "A": {"values": [], "error": "NXDOMAIN"},
            "AAAA": {"values": [], "error": "NO_ANSWER"},
            "resolver_comparison": {"results": [
                {"resolver": "google", "error": "NXDOMAIN"},
                {"resolver": "cloudflare", "error": "NXDOMAIN"},
            ]},
        },
        # No HTTP status was recorded, so neither protocol may look successful
        # or failed merely because it is missing.
        "http": {"http_status": None, "https_status": None, "errors": []},
        "server_tech": {"technologies": []},
        "errors": [],
        "subdomains": {"domain": "pinnovatech.net", "candidates": candidates},
    }


def _mixed_scan():
    return {
        "host": "alpha.example",
        "target": "alpha.example",
        "job_id": "SCAN-MIX-1",
        "status": "SUCCESS",
        "started_at": "2026-12-23T10:00:00Z",
        "completed_at": "2026-12-23T10:00:10Z",
        "dns": {"A": {"values": ["192.0.2.1"], "ttl": 300}},
        "http": {
            "http_status": 301,
            "https_status": 200,
            "final_url": "https://alpha.example/",
            "server_header": "Nginx",
            "headers": {"server": "Nginx"},
            "errors": [],
            "redirect": {
                "redirected": True, "status": 301,
                "destination": "https://alpha.example/",
            },
        },
        "server_tech": {"technologies": ["nginx", "php"]},
        "errors": [],
        "subdomains": {"domain": "alpha.example", "candidates": [
            {
                "host": "app.alpha.example", "status": "LIVE",
                "addresses": ["192.0.2.10"], "priority": True,
                "priority_evidence": {
                    "reason": "Priority rule matched and HTTPS 200 OK",
                },
                "technologies": ["wordpress"],
                "http": {"responded": True, "attempts": [
                    {"scheme": "http", "status": 301, "server": "Apache"},
                    {"scheme": "https", "status": 200, "server": "Apache"},
                ]},
            },
            {
                "host": "api.alpha.example", "status": "LIVE",
                "addresses": ["192.0.2.11"], "priority": False,
                "http": {"responded": True, "attempts": [
                    {"scheme": "https", "status": 204, "server": "Caddy"},
                ]},
            },
            {
                "host": "dns.alpha.example", "status": "UNVERIFIED",
                "addresses": ["192.0.2.12"], "priority": False,
                "http": {"responded": False},
            },
            {
                "host": "old.alpha.example", "status": "UNRESOLVED",
                "addresses": [], "priority": False, "error": "NXDOMAIN",
                "http": {"responded": False},
            },
            {
                "host": "a-very-long-discovered-subdomain-name-for-readability.alpha.example",
                "status": "UNVERIFIED",
            },
        ]},
    }


def test_partial_pinnovatech_workbook_preserves_counts_and_each_candidate_row():
    data = host_scan_xlsx(
        _pinnovatech_scan(), owner={"telegram_id": 8001, "username": "owner_one"},
    )
    archive, names = _book(data)
    assert names[0] == "Scan Summary"
    assert names[1] == "Host Inventory"
    assert "Subdomain Inventory" in names
    assert "Rejected Hosts" in names
    assert "Verified Hosts" not in names
    assert "Priority Hosts" not in names
    assert names[-1] == "Metadata"

    summary = _summary(archive, names)
    assert summary["Scan Target"] == "pinnovatech.net"
    assert summary["Scan ID"] == "SCAN-83ece0a9db"
    assert summary["Scan Status"] == "PARTIAL"
    assert summary["Classification"] == "DEAD / NON-RESOLVING"
    assert summary["Total Discovered Hosts"] == 25
    assert summary["Verified Hosts"] == 0
    assert summary["Priority Hosts"] == 0
    assert summary["Unverified Hosts"] == 24
    assert summary["Rejected Hosts"] == 1
    assert "25 discovered hosts" in summary["Scan Summary"]
    assert "24 unverified" in summary["Scan Summary"]
    assert "1 rejected" in summary["Scan Summary"]

    header, hosts = _table(archive, names, "Host Inventory")
    assert header == HOST_INVENTORY_HEADERS
    assert len(hosts) == 25
    by_host = {record["Hostname"]: record for record in hosts}
    assert len(by_host) == 25
    main = by_host["pinnovatech.net"]
    assert main["IP Address"] == "Not Resolved"
    assert main["Record Type"] == "N/A"
    assert main["HTTP Status"] == "Not Tested"
    assert main["HTTPS Status"] == "Not Tested"
    assert main["Classification"] == "DEAD / NON-RESOLVING"
    assert main["Verification Status"] == "REJECTED"
    for index in range(1, 25):
        host = "sub%d.pinnovatech.net" % index
        row = by_host[host]
        assert row["IP Address"] == "198.51.100.%d" % index
        assert row["Record Type"] == "A"
        assert row["Verification Status"] == "UNVERIFIED"
        assert "," not in row["Hostname"]
        expected_https = "No Response" if index <= 2 else "Not Tested"
        assert row["HTTPS Status"] == expected_https
        assert row["HTTP Status"] == "Not Tested"
        assert row["Hostname"] == host
    assert sum(
        1 for record in hosts if record["Verification Status"] == "UNVERIFIED"
    ) == 24
    assert sum(
        1 for record in hosts if record["Verification Status"] == "REJECTED"
    ) == 1

    sub_header, subdomains = _table(archive, names, "Subdomain Inventory")
    assert sub_header == SUBDOMAIN_INVENTORY_HEADERS
    assert len(subdomains) == 24
    assert {row["Subdomain"] for row in subdomains} == {
        "sub%d.pinnovatech.net" % index for index in range(1, 25)
    }
    for index, row in enumerate(subdomains, start=1):
        assert row["Subdomain"] == "sub%d.pinnovatech.net" % index
        assert row["Parent Domain"] == "pinnovatech.net"
        assert row["IP Address"] == "198.51.100.%d" % index
        assert row["DNS Status"] == "Resolved"
        assert row["Verification Status"] == "UNVERIFIED"
        assert row["HTTP Status"] == "Not Tested"

    rejected_header, rejected = _table(archive, names, "Rejected Hosts")
    assert rejected_header == REJECTED_HOST_HEADERS
    assert len(rejected) == 1
    assert rejected[0]["Hostname"] == "pinnovatech.net"
    assert rejected[0]["IP Address"] == "Not Resolved"
    assert "NXDOMAIN" in rejected[0]["Rejection Reason"]
    assert rejected[0]["Rejection Category"] == "HOST CLASSIFICATION"

    # The workbook preserves real formatting, frozen headers, filters and
    # data types.  No merged cells are used in any worksheet.
    styles = archive.read("xl/styles.xml").decode("utf-8")
    assert "<b/>" in styles and "FFDDEBF7" in styles and "FFF2F7FC" in styles
    assert 'numFmtId="164"' in styles and "dd/mm/yyyy hh:mm" in styles
    summary_xml = _sheet_xml(archive, names, "Scan Summary")
    assert '<c r="B4" s="4"><v>' in summary_xml
    assert '<c r="B5" s="4"><v>' in summary_xml
    assert '<c r="B8" s="3"><v>25</v></c>' in summary_xml
    assert '<autoFilter ref="A1:B13"/>' in summary_xml
    host_xml = _sheet_xml(archive, names, "Host Inventory")
    assert '<autoFilter ref="A1:J26"/>' in host_xml
    assert 'state="frozen"' in host_xml
    assert "<cols>" in host_xml and 'customWidth="1"' in host_xml
    assert '<c r="A2" s="3" t="inlineStr">' in host_xml
    assert '<c r="A3" s="0" t="inlineStr">' in host_xml
    assert '<c r="A2" s="2"' not in host_xml
    assert '<c r="A1" s="2" t="inlineStr">' in host_xml
    for title in names:
        xml = _sheet_xml(archive, names, title)
        assert "<mergeCells" not in xml


def test_mixed_scan_distributes_host_and_subdomain_properties_by_column():
    data = host_scan_xlsx(_mixed_scan(), job_id="SCAN-MIX-1")
    archive, names = _book(data)
    required = [
        "Scan Summary", "Host Inventory", "Subdomain Inventory",
        "Verified Hosts", "Priority Hosts", "Rejected Hosts",
    ]
    assert names[:6] == required
    assert names[-1] == "Metadata"

    summary = _summary(archive, names)
    assert summary["Total Discovered Hosts"] == 6
    assert summary["Verified Hosts"] == 3
    assert summary["Priority Hosts"] == 1
    assert summary["Unverified Hosts"] == 2
    assert summary["Rejected Hosts"] == 1
    assert summary["Classification"] == "WORKING / REACHABLE"

    host_header, hosts = _table(archive, names, "Host Inventory")
    assert host_header == HOST_INVENTORY_HEADERS
    assert len(hosts) == 6
    by_host = {record["Hostname"]: record for record in hosts}
    main = by_host["alpha.example"]
    assert main["IP Address"] == "192.0.2.1"
    assert main["Record Type"] == "A"
    assert main["HTTP Status"] == "301 Moved Permanently"
    assert main["HTTPS Status"] == "200 OK"
    assert main["Server"] == "Nginx"
    assert main["Web Technology"] == "nginx, php"
    assert main["Verification Status"] == "VERIFIED"
    app = by_host["app.alpha.example"]
    assert app["IP Address"] == "192.0.2.10"
    assert app["HTTP Status"] == "301 Moved Permanently"
    assert app["HTTPS Status"] == "200 OK"
    assert app["Server"] == "Apache"
    assert app["Web Technology"] == "wordpress"
    assert app["Classification"].startswith("QUALIFIED PRIORITY")
    assert app["Verification Status"] == "VERIFIED"
    api = by_host["api.alpha.example"]
    assert api["IP Address"] == "192.0.2.11"
    assert api["HTTP Status"] == "Not Tested"
    assert api["HTTPS Status"] == "204 No Content"
    assert api["Server"] == "Caddy"
    assert api["Verification Status"] == "VERIFIED"
    dns_only = by_host["dns.alpha.example"]
    assert dns_only["IP Address"] == "192.0.2.12"
    assert dns_only["HTTP Status"] == "Not Tested"
    assert dns_only["HTTPS Status"] == "Not Tested"
    assert dns_only["Verification Status"] == "UNVERIFIED"
    old = by_host["old.alpha.example"]
    assert old["IP Address"] == "Not Resolved"
    assert old["HTTP Status"] == "Not Tested"
    assert old["Verification Status"] == "REJECTED"
    bare = by_host[
        "a-very-long-discovered-subdomain-name-for-readability.alpha.example"
    ]
    assert bare["IP Address"] == "Not Resolved"
    assert bare["Record Type"] == "N/A"
    assert bare["HTTP Status"] == "Not Tested"
    assert bare["HTTPS Status"] == "Not Tested"
    assert bare["Server"] == "Not Detected"
    assert bare["Web Technology"] == "Not Detected"
    assert bare["Verification Status"] == "UNVERIFIED"
    assert all(len(record) == len(host_header) for record in hosts)

    sub_header, subdomains = _table(archive, names, "Subdomain Inventory")
    assert sub_header == SUBDOMAIN_INVENTORY_HEADERS
    assert len(subdomains) == 5
    assert "alpha.example" not in {row["Subdomain"] for row in subdomains}
    sub_by_host = {row["Subdomain"]: row for row in subdomains}
    assert sub_by_host["app.alpha.example"]["Parent Domain"] == "alpha.example"
    assert sub_by_host["app.alpha.example"]["DNS Status"] == "Resolved"
    assert sub_by_host["app.alpha.example"]["HTTPS Status"] == "200 OK"
    assert sub_by_host["app.alpha.example"]["Verification Status"] == "VERIFIED"
    assert sub_by_host["old.alpha.example"]["DNS Status"] == "NXDOMAIN"
    assert sub_by_host["old.alpha.example"]["Verification Status"] == "REJECTED"
    bare_sub = sub_by_host[
        "a-very-long-discovered-subdomain-name-for-readability.alpha.example"
    ]
    assert bare_sub["DNS Status"] == "Not Resolved"
    assert bare_sub["HTTP Status"] == "Not Tested"
    assert bare_sub["HTTPS Status"] == "Not Tested"
    assert bare_sub["Server"] == "Not Detected"
    assert bare_sub["Verification Status"] == "UNVERIFIED"

    verified_header, verified = _table(archive, names, "Verified Hosts")
    assert verified_header == VERIFIED_HOST_HEADERS
    assert {row["Hostname"] for row in verified} == {
        "alpha.example", "app.alpha.example", "api.alpha.example",
    }
    assert all(row["Verification Evidence"] for row in verified)

    priority_header, priority = _table(archive, names, "Priority Hosts")
    assert priority_header == PRIORITY_HOST_HEADERS
    assert len(priority) == 1
    assert priority[0]["Hostname"] == "app.alpha.example"
    assert priority[0]["IP Address"] == "192.0.2.10"
    assert priority[0]["Priority Level"] == "QUALIFIED PRIORITY"
    assert priority[0]["Reason for Priority"] == "Priority rule matched and HTTPS 200 OK"

    rejected_header, rejected = _table(archive, names, "Rejected Hosts")
    assert rejected_header == REJECTED_HOST_HEADERS
    assert len(rejected) == 1
    assert rejected[0]["Hostname"] == "old.alpha.example"
    assert "NXDOMAIN" in rejected[0]["Rejection Reason"]
    assert rejected[0]["Rejection Category"] == "DNS NEGATIVE ANSWER"

    # Missing properties never shift the row; the long hostname widens its
    # column and stays wrapped.
    host_xml = _sheet_xml(archive, names, "Host Inventory")
    assert re.search(r'<col min="2" max="2" width="60"', host_xml)
    styles = archive.read("xl/styles.xml").decode("utf-8")
    assert 'wrapText="1"' in styles
    assert "<mergeCells" not in host_xml
    assert len(_rows(_sheet_xml(archive, names, "Verified Hosts"))[1:]) == 3
    assert len(_rows(_sheet_xml(archive, names, "Priority Hosts"))[1:]) == 1
    assert len(_rows(_sheet_xml(archive, names, "Rejected Hosts"))[1:]) == 1


def test_workbook_omits_sheets_for_absent_datasets_and_keeps_pdf_csv_unchanged():
    scan = {
        "host": "single.example", "target": "single.example",
        "job_id": "SCAN-SINGLE", "status": "SUCCESS",
        "started_at": "2026-12-23T10:00:00Z",
        "completed_at": "2026-12-23T10:00:02Z",
        "dns": {"A": {"values": ["203.0.113.7"]}},
        "http": {"http_status": 200, "https_status": 200, "errors": []},
        "server_tech": {"technologies": ["nginx"]},
        "errors": [],
    }
    data = host_scan_xlsx(scan)
    archive, names = _book(data)
    assert names[:3] == ["Scan Summary", "Host Inventory", "Verified Hosts"]
    assert names[-1] == "Metadata"
    assert "Subdomain Inventory" not in names
    assert "Priority Hosts" not in names
    assert "Rejected Hosts" not in names
    header, hosts = _table(archive, names, "Host Inventory")
    assert header == HOST_INVENTORY_HEADERS
    assert len(hosts) == 1
    assert hosts[0]["Hostname"] == "single.example"
    assert hosts[0]["HTTP Status"] == "200 OK"
    assert hosts[0]["HTTPS Status"] == "200 OK"
    assert hosts[0]["Verification Status"] == "VERIFIED"
    summary = _summary(archive, names)
    assert summary["Total Discovered Hosts"] == 1
    assert summary["Verified Hosts"] == 1
    assert summary["Priority Hosts"] == 0
    assert summary["Unverified Hosts"] == 0
    assert summary["Rejected Hosts"] == 0
    assert summary["Classification"] == "WORKING / REACHABLE"

    # Existing PDF and CSV exports keep their own layouts and content.
    csv_text = host_scan_csv(scan, job_id="SCAN-SINGLE").decode("utf-8-sig")
    assert "HOST REGISTRY" in csv_text
    assert "HOST REGISTRY" in csv_text and "single.example" in csv_text
    pdf = host_scan_pdf(scan, job_id="SCAN-SINGLE")
    assert pdf[:4] == b"%PDF" and b"single.example" in pdf


def test_dead_scan_without_subdomains_does_not_create_empty_candidate_sheets():
    scan = {
        "host": "gone.example", "target": "gone.example",
        "job_id": "SCAN-GONE", "status": "PARTIAL",
        "namespace": "PUBLIC DNS \u00b7 NXDOMAIN",
        "dns": {
            "A": {"values": [], "error": "NXDOMAIN"},
            "resolver_comparison": {"results": [
                {"resolver": "google", "error": "NXDOMAIN"},
                {"resolver": "cloudflare", "error": "NXDOMAIN"},
            ]},
        },
        "http": {"http_status": None, "https_status": None, "errors": []},
        "errors": [],
    }
    archive, names = _book(host_scan_xlsx(scan))
    assert names[0] == "Scan Summary"
    assert names[1] == "Host Inventory"
    assert "Rejected Hosts" in names
    assert "Subdomain Inventory" not in names
    assert "Verified Hosts" not in names
    assert "Priority Hosts" not in names
    summary = _summary(archive, names)
    assert summary["Total Discovered Hosts"] == 1
    assert summary["Rejected Hosts"] == 1
    assert summary["Verified Hosts"] == 0
    assert summary["Unverified Hosts"] == 0
    header, rejected = _table(archive, names, "Rejected Hosts")
    assert header == REJECTED_HOST_HEADERS
    assert rejected[0]["Hostname"] == "gone.example"
    assert "NXDOMAIN" in rejected[0]["Rejection Reason"]


def _csv_executive(scan):
    data = host_scan_csv(scan, job_id=scan.get("job_id")).decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(data)))
    header = rows[0]
    field_index = header.index("Field")
    value_index = header.index("Value")
    summary = {}
    for row in rows[1:]:
        if row and row[0] == "EXECUTIVE SUMMARY":
            summary[row[field_index]] = row[value_index]
    return summary


def _assert_reconciled(summary, discovered, verified, unverified, rejected, priority=None):
    assert summary["Total Discovered Hosts"] == discovered
    assert summary["Verified Hosts"] == verified
    assert summary["Unverified Hosts"] == unverified
    assert summary["Rejected Hosts"] == rejected
    assert discovered == verified + unverified + rejected
    if priority is not None:
        assert summary["Priority Hosts"] == priority
        assert priority <= verified


def _timeout_scan():
    return {
        "host": "timeout.example", "target": "timeout.example",
        "job_id": "SCAN-TIMEOUT", "status": "PARTIAL",
        "namespace": "DNS INCONCLUSIVE",
        "dns": {
            "A": {"values": [], "error": "timeout"},
            "AAAA": {"values": [], "error": "timeout"},
            "resolver_comparison": {"results": [
                {"resolver": "google", "error": "timeout"},
                {"resolver": "cloudflare", "error": "timeout"},
            ]},
        },
        "http": {"http_status": None, "https_status": None, "errors": []},
        "errors": ["DNS timeout"],
        "subdomains": {"domain": "timeout.example", "candidates": [{
            "host": "api.timeout.example", "status": "UNRESOLVED",
            "error": "timeout", "http": {"responded": False},
        }]},
    }


def _servfail_scan():
    scan = _timeout_scan()
    scan["host"] = scan["target"] = "servfail.example"
    scan["job_id"] = "SCAN-SERVFAIL"
    scan["dns"]["A"]["error"] = "servfail"
    scan["dns"]["AAAA"]["error"] = "servfail"
    scan["dns"]["resolver_comparison"]["results"] = [
        {"resolver": "google", "error": "servfail"},
        {"resolver": "cloudflare", "error": "servfail"},
    ]
    scan["subdomains"] = {"domain": "servfail.example", "candidates": [{
        "host": "api.servfail.example", "status": "UNAVAILABLE",
        "error": "servfail", "http": {"responded": False},
    }]}
    return scan


def _root_resolves_all_subs_nxdomain_scan():
    return {
        "host": "root.example", "target": "root.example",
        "job_id": "SCAN-ROOT-OK", "status": "SUCCESS",
        "dns": {"A": {"values": ["203.0.113.5"]}},
        "http": {
            "http_status": 200, "https_status": 200,
            "server_header": "Nginx", "errors": [],
        },
        "server_tech": {"technologies": ["nginx"]},
        "errors": [],
        "subdomains": {"domain": "root.example", "candidates": [
            {"host": "a.root.example", "status": "UNRESOLVED", "error": "nxdomain",
             "http": {"responded": False}},
            {"host": "b.root.example", "status": "UNRESOLVED", "error": "nxdomain",
             "http": {"responded": False}},
            {"host": "c.root.example", "status": "UNRESOLVED", "error": "nxdomain",
             "http": {"responded": False}},
        ]},
    }


def test_timeout_is_unverified_never_rejected():
    scan = _timeout_scan()
    assert candidate_category(scan["subdomains"]["candidates"][0]) == "inconclusive"
    data = host_scan_xlsx(scan)
    archive, names = _book(data)
    assert "Rejected Hosts" not in names
    assert "Verified Hosts" not in names
    summary = _summary(archive, names)
    assert summary["Classification"] == "INCONCLUSIVE"
    _assert_reconciled(summary, 2, 0, 2, 0, priority=0)
    header, hosts = _table(archive, names, "Host Inventory")
    assert header == HOST_INVENTORY_HEADERS
    assert {row["Verification Status"] for row in hosts} == {"UNVERIFIED"}
    assert all(row["HTTP Status"] == "Not Tested" for row in hosts)
    csv_summary = _csv_executive(scan)
    assert int(csv_summary["Total discovered hosts"]) == 2
    assert int(csv_summary["Rejected hosts"]) == 0
    assert int(csv_summary["Unverified hosts"]) == 2


def test_servfail_is_unverified_never_rejected():
    scan = _servfail_scan()
    assert candidate_category(scan["subdomains"]["candidates"][0]) == "inconclusive"
    archive, names = _book(host_scan_xlsx(scan))
    assert "Rejected Hosts" not in names
    summary = _summary(archive, names)
    assert summary["Classification"] == "INCONCLUSIVE"
    _assert_reconciled(summary, 2, 0, 2, 0, priority=0)
    header, hosts = _table(archive, names, "Host Inventory")
    assert header == HOST_INVENTORY_HEADERS
    assert {row["Verification Status"] for row in hosts} == {"UNVERIFIED"}


def test_interrupted_scan_is_unverified_even_with_nxdomain_evidence():
    scan = {
        "host": "interrupted.example", "target": "interrupted.example",
        "job_id": "SCAN-INTERRUPTED", "status": "INTERRUPTED",
        "namespace": "PUBLIC DNS \u00b7 NXDOMAIN",
        "dns": {
            "A": {"values": [], "error": "nxdomain"},
            "resolver_comparison": {"results": [
                {"resolver": "google", "error": "NXDOMAIN"},
                {"resolver": "cloudflare", "error": "NXDOMAIN"},
            ]},
        },
        "http": {"errors": []},
        "errors": ["scan interrupted"],
        "subdomains": {"domain": "interrupted.example", "candidates": [{
            "host": "api.interrupted.example", "status": "UNRESOLVED",
            "error": "nxdomain", "http": {"responded": False},
        }]},
    }
    archive, names = _book(host_scan_xlsx(scan))
    assert "Rejected Hosts" not in names
    summary = _summary(archive, names)
    assert summary["Classification"] == "INCONCLUSIVE"
    _assert_reconciled(summary, 2, 0, 2, 0, priority=0)
    _header, hosts = _table(archive, names, "Host Inventory")
    assert {row["Verification Status"] for row in hosts} == {"UNVERIFIED"}


def test_skipped_http_stage_is_unverified_not_rejected():
    scan = {
        "host": "dns-only.example", "target": "dns-only.example",
        "job_id": "SCAN-NO-HTTP", "status": "SUCCESS",
        "dns": {"A": {"values": ["203.0.113.9"]}},
        "http": {},
        "errors": [],
        "subdomains": {"domain": "dns-only.example", "candidates": [{
            "host": "www.dns-only.example", "status": "UNVERIFIED",
            "addresses": ["203.0.113.10"], "http": {"responded": False},
        }]},
    }
    archive, names = _book(host_scan_xlsx(scan))
    assert "Rejected Hosts" not in names
    assert "Verified Hosts" not in names
    summary = _summary(archive, names)
    assert summary["Classification"] == "DNS RESOLVED / HTTP UNAVAILABLE"
    _assert_reconciled(summary, 2, 0, 2, 0, priority=0)
    _header, hosts = _table(archive, names, "Host Inventory")
    assert all(row["HTTP Status"] == "Not Tested" for row in hosts)
    assert all(row["HTTPS Status"] == "Not Tested" for row in hosts)
    assert all(row["Verification Status"] == "UNVERIFIED" for row in hosts)


def test_root_resolves_while_all_subdomains_are_nxdomain():
    scan = _root_resolves_all_subs_nxdomain_scan()
    counts = host_scan_counts(scan)
    assert counts == {
        "discovered": 4, "verified": 1, "unverified": 0,
        "rejected": 3, "priority": 0,
        "priority_subset_of_verified": True,
    }
    archive, names = _book(host_scan_xlsx(scan))
    summary = _summary(archive, names)
    _assert_reconciled(summary, 4, 1, 0, 3, priority=0)
    assert summary["Classification"] == "WORKING / REACHABLE"
    assert "Priority is a subset of verified: YES" in summary["Scan Summary"]
    _header, verified = _table(archive, names, "Verified Hosts")
    assert [row["Hostname"] for row in verified] == ["root.example"]
    _header, rejected = _table(archive, names, "Rejected Hosts")
    assert {row["Hostname"] for row in rejected} == {
        "a.root.example", "b.root.example", "c.root.example",
    }
    assert all("NXDOMAIN" in row["Rejection Reason"].upper() for row in rejected)


def test_counts_are_identical_for_model_csv_pdf_and_xlsx(monkeypatch):
    from reports import pdf_report

    scan = _root_resolves_all_subs_nxdomain_scan()
    expected = host_scan_counts(scan)
    model = host_report_model(scan, job_id=scan["job_id"])
    assert model["counts"] == expected
    csv_summary = _csv_executive(scan)
    assert int(csv_summary["Total discovered hosts"]) == expected["discovered"]
    assert int(csv_summary["Verified hosts"]) == expected["verified"]
    assert int(csv_summary["Priority hosts"]) == expected["priority"]
    assert int(csv_summary["Unverified hosts"]) == expected["unverified"]
    assert int(csv_summary["Rejected hosts"]) == expected["rejected"]
    assert csv_summary["Priority is a subset of verified"] == "YES"

    captured = []
    original = pdf_report._section

    def capture(title, rows, accent, styles):
        if "EXECUTIVE SUMMARY" in str(title):
            captured.extend(rows)
        return original(title, rows, accent, styles)

    monkeypatch.setattr(pdf_report, "_section", capture)
    assert pdf_report.host_scan_pdf(scan, job_id=scan["job_id"])[:4] == b"%PDF"
    pdf_rows = dict((label, value) for label, value, *_ in captured)
    assert pdf_rows["Total discovered hosts"] == expected["discovered"]
    assert pdf_rows["Verified hosts"] == expected["verified"]
    assert pdf_rows["Priority hosts"] == expected["priority"]
    assert pdf_rows["Unverified hosts"] == expected["unverified"]
    assert pdf_rows["Rejected hosts"] == expected["rejected"]
    assert pdf_rows["Priority is a subset of verified"] == "YES"


def test_inventory_counts_reject_mismatched_priority_and_unknown_states():
    with pytest.raises(ValueError):
        count_inventory_records([{"verification": "UNVERIFIED", "priority": True}])
    with pytest.raises(ValueError):
        count_inventory_records([{"verification": "BOGUS"}])
    counts = count_inventory_records([
        {"verification": "VERIFIED", "priority": True},
        {"verification": "UNVERIFIED", "priority": False},
        {"verification": "REJECTED", "priority": False},
    ])
    assert counts["discovered"] == counts["verified"] + counts["unverified"] + counts["rejected"]
    assert counts["priority"] <= counts["verified"]


def test_formula_injection_and_control_characters_are_neutralized():
    scan = {
        "host": "safe.example", "target": "safe.example",
        "job_id": "SCAN-SAFE", "status": "SUCCESS",
        "dns": {
            "A": {"values": ["203.0.113.5"]},
            "TXT": {"values": ["=1+1\x07"]},
        },
        "http": {
            "http_status": 200, "https_status": 200,
            "server_header": '=HYPERLINK("http://evil.example","x")',
            "errors": [],
        },
        "server_tech": {"technologies": ["+cmd|' /C calc'!A0"]},
        "errors": [],
        "subdomains": {"domain": "safe.example", "candidates": [{
            "host": "bad\x00.example", "status": "UNVERIFIED",
            "addresses": ["203.0.113.6"], "server": "@SUM(A1:A2)",
            "error": "timeout\x01", "http": {"responded": False},
        }]},
    }
    data = host_scan_xlsx(scan)
    archive, names = _book(data)
    all_xml = "".join(
        archive.read(name).decode("utf-8", "ignore")
        for name in archive.namelist() if name.startswith("xl/worksheets/")
    )
    assert not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", all_xml)
    header, hosts = _table(archive, names, "Host Inventory")
    assert header == HOST_INVENTORY_HEADERS
    by_host = {row["Hostname"]: row for row in hosts}
    assert by_host["safe.example"]["Server"].startswith("'=HYPERLINK")
    assert by_host["safe.example"]["Web Technology"].startswith("'+cmd")
    assert by_host["bad.example"]["Server"].startswith("'@SUM")
    dns_header, dns_rows = _table(archive, names, "DNS Records")
    assert dns_header[1] == "Value"
    assert any(row["Value"].startswith("'=1+1") for row in dns_rows)

    csv_text = host_scan_csv(scan).decode("utf-8-sig")
    assert not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", csv_text)
    assert "'=HYPERLINK" in csv_text
    assert ",=HYPERLINK" not in csv_text
    assert "'+cmd" in csv_text
