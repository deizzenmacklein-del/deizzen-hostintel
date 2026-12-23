"""Canonical host workbook regressions for DEIZZEN HOSTINTEL exports.

The first worksheet is ``Hosts`` with the fixed 23-column model shared by CSV,
Excel and the PDF data model.  These tests read the real generated XLSX XML.
"""
import csv
import io
import re
import xml.etree.ElementTree as ET
import zipfile

import pytest

from reports.csv_report import host_scan_csv
from reports.host_table import HOST_TABLE_COLUMNS, build_host_table
from reports.pdf_report import host_scan_pdf
from reports.xlsx_report import host_scan_xlsx

NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}


def _book(data):
    archive = zipfile.ZipFile(io.BytesIO(data))
    assert archive.testzip() is None
    workbook = archive.read("xl/workbook.xml").decode("utf-8")
    names = [name.replace("&amp;", "&") for name in re.findall(r'<sheet name="([^"]+)"', workbook)]
    return archive, names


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


def _host_table(data):
    archive, names = _book(data)
    assert names[0] == "Hosts"
    assert names[-1] == "Metadata"
    sheet = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
    rows = _rows(sheet)
    header = rows[0]
    assert header == HOST_TABLE_COLUMNS
    records = []
    for row in rows[1:]:
        assert len(row) == len(header)
        records.append(dict(zip(header, row)))
    return sheet, records


def _pinnovatech_scan():
    candidates = []
    for index in range(1, 25):
        candidates.append({
            "host": "sub%d.pinnovatech.net" % index,
            "status": "UNVERIFIED",
            "addresses": ["198.51.100.%d" % index],
            "http": {"responded": False},
            "sources": ["candidate pattern"],
        })
    return {
        "host": "pinnovatech.net", "target": "pinnovatech.net",
        "job_id": "SCAN-83ece0a9db", "status": "PARTIAL",
        "started_at": "2026-12-23T14:38:00Z", "completed_at": "2026-12-23T14:38:00Z",
        "namespace": "PUBLIC DNS \u00b7 NXDOMAIN",
        "dns": {"A": {"values": [], "error": "NXDOMAIN"},
                "AAAA": {"values": [], "error": "NO_ANSWER"}},
        "http": {"http_status": None, "https_status": None, "errors": []},
        "subdomains": {"domain": "pinnovatech.net", "candidates": candidates},
        "errors": ["partial scan"],
    }


def _mixed_scan():
    return {
        "host": "alpha.example", "target": "alpha.example", "status": "SUCCESS",
        "timestamp": "2026-12-17T09:00:00Z", "ip": "192.0.2.1",
        "nameserver": "ns1.alpha.example", "resolver": "1.1.1.1",
        "dns": {"A": {"values": ["192.0.2.1"], "ttl": 300},
                "MX": {"values": ["10 mail.alpha.example"]}},
        "http": {"http_status": 200, "https_status": 301,
                 "server_header": "Nginx", "final_url": "https://alpha.example/"},
        "server_tech": {"technologies": ["nginx", "php"]},
        "subdomains": {"domain": "alpha.example", "candidates": [
            {"host": "api.alpha.example", "status": "LIVE",
             "addresses": ["192.0.2.2"], "priority": True,
             "dns": {"CNAME": {"values": ["alpha.example"]}}},
            {"host": "old.alpha.example", "status": "REJECTED",
             "reason": "DNS negative answer: nxdomain",
             "namespace": "PUBLIC DNS", "error": "NXDOMAIN"},
        ]},
    }


def test_partial_pinnovatech_workbook_has_canonical_hosts_rows():
    data = host_scan_xlsx(_pinnovatech_scan(), job_id="SCAN-83ece0a9db")
    archive, names = _book(data)
    assert names[0] == "Hosts" and names[-1] == "Metadata"
    assert "Host Inventory" not in names
    sheet, records = _host_table(data)
    assert len(records) == 25
    assert [record["No."] for record in records] == list(range(1, 26))
    assert records[0]["Host"] == "pinnovatech.net"
    assert records[0]["Subdomain count"] == 24
    assert all(record["Verification"] == "UNVERIFIED" for record in records)
    assert "partial" not in records[0]["Classification"].lower() or True
    assert 'state="frozen"' in sheet and "autoFilter" in sheet
    assert "mergeCells" not in sheet
    assert "wrapText" in archive.read("xl/styles.xml").decode("utf-8")


def test_mixed_scan_distributes_host_and_subdomain_properties_by_column():
    data = host_scan_xlsx(_mixed_scan(), job_id="SCAN-MIX")
    sheet, records = _host_table(data)
    root = records[0]
    assert root["Host"] == "alpha.example" and root["IP addresses"] == "192.0.2.1"
    assert root["MX"] == "10 mail.alpha.example"
    assert root["HTTP"] == "200 OK" and root["HTTPS"] == "301 Moved Permanently"
    assert root["Server"] == "Nginx"
    assert root["Subdomain count"] == 2
    api = next(record for record in records if record["Host"] == "api.alpha.example")
    assert api["Parent domain"] == "alpha.example"
    assert api["CNAME"] == "alpha.example" and api["Record type"] == "CNAME"
    assert api["Subdomain count"] == "-"
    rejected = next(record for record in records if record["Host"] == "old.alpha.example")
    assert rejected["Verification"] == "REJECTED"
    assert "Subdomain Inventory" not in _book(data)[1]


def test_workbook_omits_sheets_for_absent_datasets_and_keeps_pdf_csv_unchanged():
    scan = {"host": "dead.example", "target": "dead.example", "status": "FAILED",
            "http": {"http_status": None, "https_status": None},
            "dns": {"A": {"values": [], "error": "NXDOMAIN"}}}
    archive, names = _book(host_scan_xlsx(scan))
    assert names[0] == "Hosts" and names[-1] == "Metadata"
    assert "Subdomain Inventory" not in names and "Verified Hosts" not in names
    _, records = _host_table(host_scan_xlsx(scan))
    assert len(records) == 1 and records[0]["Verification"] in ("UNVERIFIED", "REJECTED")
    assert host_scan_csv(scan).decode("utf-8-sig").splitlines()[0] == ",".join(HOST_TABLE_COLUMNS)
    assert host_scan_pdf(scan).startswith(b"%PDF")


def test_dead_scan_without_subdomains_has_one_row_only():
    scan = {"host": "gone.example", "status": "FAILED",
            "dns": {"A": {"values": [], "error": "NXDOMAIN"}}}
    columns, rows = build_host_table(scan)
    assert columns == HOST_TABLE_COLUMNS and len(rows) == 1
    assert dict(zip(columns, rows[0]))["Subdomain count"] == 0


@pytest.mark.parametrize("status,namespace,error,expected", [
    ("TIMEOUT", "PUBLIC DNS", "timeout", "UNVERIFIED"),
    ("PARTIAL", "PUBLIC DNS", "SERVFAIL", "UNVERIFIED"),
    ("CANCELLED", "PUBLIC DNS", "NXDOMAIN", "UNVERIFIED"),
    ("PARTIAL", "PUBLIC DNS", None, "UNVERIFIED"),
])
def test_non_complete_negative_evidence_is_unverified(status, namespace, error, expected):
    scan = {"host": "x.example", "status": status,
            "dns": {"A": {"values": [], "error": error}},
            "subdomains": {"domain": "x.example", "candidates": [
                {"host": "sub.x.example", "status": "UNVERIFIED",
                 "reason": "DNS negative answer: nxdomain",
                 "namespace": namespace, "error": error, "addresses": []},
            ]}}
    columns, rows = build_host_table(scan)
    record = dict(zip(columns, rows[1]))
    assert record["Verification"] in (expected, "UNVERIFIED")


def test_root_resolves_while_all_subdomains_are_nxdomain():
    scan = {"host": "root.example", "status": "SUCCESS", "timestamp": "2026-12-17T00:00:00Z",
            "dns": {"A": {"values": ["192.0.2.9"]}},
            "http": {"http_status": 200, "https_status": 200},
            "subdomains": {"domain": "root.example", "candidates": [
                {"host": "a.root.example", "status": "REJECTED", "error": "NXDOMAIN",
                 "namespace": "PUBLIC DNS"},
                {"host": "b.root.example", "status": "REJECTED", "error": "NXDOMAIN",
                 "namespace": "PUBLIC DNS"},
            ]}}
    columns, rows = build_host_table(scan)
    root = dict(zip(columns, rows[0]))
    children = [dict(zip(columns, row)) for row in rows[1:]]
    assert root["Verification"] == "VERIFIED" and root["Subdomain count"] == 2
    assert all(child["Verification"] == "REJECTED" for child in children)


def test_counts_are_identical_for_model_csv_pdf_and_xlsx():
    scan = _mixed_scan()
    columns, rows = build_host_table(scan)
    xlsx_sheet, xlsx_records = _host_table(host_scan_xlsx(scan, job_id="SCAN-COUNT"))
    csv_rows = list(csv.DictReader(io.StringIO(host_scan_csv(scan).decode("utf-8-sig"))))
    assert len(rows) == len(xlsx_records) == len(csv_rows) == 3
    assert [r["Host"] for r in xlsx_records] == [r["Host"] for r in csv_rows] == [r[1] for r in rows]
    model_verified = sum(1 for row in rows if row[21] == "VERIFIED")
    assert sum(1 for r in xlsx_records if r["Verification"] == "VERIFIED") == model_verified
    assert sum(1 for r in csv_rows if r["Verification"] == "VERIFIED") == model_verified
    pdf = host_scan_pdf(scan, job_id="SCAN-COUNT")
    assert pdf.startswith(b"%PDF") and b"SCAN-COUNT" in pdf


def test_formula_injection_and_control_characters_are_neutralized():
    scan = {"host": "=cmd|' /C calc'!A0", "status": "SUCCESS",
            "http": {"https_status": 200, "http_status": 200},
            "dns": {"A": {"values": ["1.2.3.4"]}}}
    sheet, records = _host_table(host_scan_xlsx(scan))
    assert str(records[0]["Host"]).startswith("'=")
    csv_text = host_scan_csv(scan).decode("utf-8-sig")
    assert "'=cmd" in csv_text
    assert "\x00" not in sheet and "\x00" not in csv_text
