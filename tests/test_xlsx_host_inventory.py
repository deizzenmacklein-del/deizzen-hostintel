"""Approved host export regressions.

Host CSV and XLSX now use one row per host scan and the fixed approved column
layout owned by ``reports.approved_export``.  Verified live subdomains move to
a separate admin-only file.  PDF, CSV and the shared report model still use the
same stored scan facts.
"""
import csv
import io
import re
import zipfile

import pytest

from bot.ui.discovery_view import candidate_category
from reports.approved_export import (
    COLUMNS, GROUPS, approved_row, subdomains_csv, subdomains_xlsx,
    verified_subdomain_rows,
)
from reports.csv_report import host_scan_csv
from reports.inventory_counts import count_inventory_records, host_scan_counts
from reports.pdf_report import host_scan_pdf
from reports.report_model import host_report_model
from reports.xlsx_report import host_scan_xlsx

NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}


def _book(data):
    archive = zipfile.ZipFile(io.BytesIO(data))
    assert archive.testzip() is None
    workbook = archive.read("xl/workbook.xml").decode("utf-8")
    names = [name.replace("&amp;", "&") for name in re.findall(r'<sheet name="([^"]+)"', workbook)]
    return archive, names


def _rows(xml):
    import xml.etree.ElementTree as ET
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


def _approved_workbook(data):
    archive, names = _book(data)
    assert names == ["Host Scan"]
    sheet = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
    rows = _rows(sheet)
    assert [cell for cell in rows[0] if cell] == [group[0] for group in GROUPS]
    assert rows[1] == COLUMNS
    records = []
    for row in rows[2:]:
        assert len(row) == len(COLUMNS)
        records.append(dict(zip(COLUMNS, row)))
    return sheet, records


def _by_host(records):
    return {record["Host"]: record for record in records}


def _csv_rows(scan, job_id=None):
    data = host_scan_csv(scan, job_id=job_id or scan.get("job_id"))
    return list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))


def _pdf_summary(monkeypatch, scan, job_id=None):
    from reports import pdf_report

    captured = []
    original = pdf_report._section

    def capture(title, rows, accent, styles):
        if "EXECUTIVE SUMMARY" in str(title):
            captured.extend(rows)
        return original(title, rows, accent, styles)

    monkeypatch.setattr(pdf_report, "_section", capture)
    pdf = host_scan_pdf(scan, job_id=job_id or scan.get("job_id"))
    assert pdf.startswith(b"%PDF")
    return dict((row[0], row[1]) for row in captured)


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
             "http_status": 200,
             "dns": {"CNAME": {"values": ["alpha.example"]}}},
            {"host": "old.alpha.example", "status": "REJECTED",
             "reason": "DNS negative answer: nxdomain",
             "namespace": "PUBLIC DNS", "error": "NXDOMAIN"},
        ]},
    }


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


def test_partial_pinnovatech_workbook_has_one_main_row_and_no_candidate_sheet():
    scan = _pinnovatech_scan()
    data = host_scan_xlsx(scan, job_id="SCAN-83ece0a9db")
    archive, names = _book(data)
    assert names == ["Host Scan"]
    sheet, records = _approved_workbook(data)
    assert len(records) == 1
    main = records[0]
    assert main["No."] == "1" and main["Host"] == "pinnovatech.net"
    assert main["Status"] == "UNVERIFIED"
    assert main["IP"] == "-"
    assert main["HTTP"] == "Not Tested" and main["HTTPS"] == "Not Tested"
    assert main["Subdomains checked"] == "24"
    assert main["Live subdomains"] == "0"
    assert 'state="frozen"' in sheet and "autoFilter" in sheet
    assert "mergeCells" in sheet
    assert "wrapText" in archive.read("xl/styles.xml").decode("utf-8")
    assert len(verified_subdomain_rows(scan, job_id="SCAN-83ece0a9db")) == 0

    counts = host_scan_counts(scan)
    assert counts == {
        "discovered": 25, "verified": 0, "unverified": 25,
        "rejected": 0, "priority": 0, "priority_subset_of_verified": True,
    }


def test_mixed_scan_exports_main_row_and_separate_verified_subdomain_file():
    scan = _mixed_scan()
    data = host_scan_xlsx(scan, job_id="SCAN-MIX")
    _, records = _approved_workbook(data)
    assert len(records) == 1
    root = records[0]
    assert root["Host"] == "alpha.example" and root["IP"] == "192.0.2.1"
    assert root["MX"] == "10 mail.alpha.example"
    assert root["HTTP"] == "200 OK" and root["HTTPS"] == "301 Moved Permanently"
    assert root["Server"] == "Nginx"
    assert root["Subdomains checked"] == "2" and root["Live subdomains"] == "1"
    assert "api.alpha.example" not in host_scan_csv(scan).decode("utf-8-sig")

    subs = verified_subdomain_rows(scan, job_id="SCAN-MIX")
    assert len(subs) == 1
    api = dict(zip(COLUMNS, subs[0]))
    assert api["Host"] == "api.alpha.example"
    assert api["HTTP"] == "200 OK" and api["HTTPS"] == "Not Tested"
    assert api["CNAME"] == "alpha.example"
    assert api["MX"] == "-" and api["Name servers"] == "-" and api["TXT"] == "-"
    assert "old.alpha.example" not in " ".join(subs[0])

    csv_rows = list(csv.DictReader(io.StringIO(
        subdomains_csv(scan, job_id="SCAN-MIX").decode("utf-8-sig"))))
    assert len(csv_rows) == 1 and csv_rows[0]["Host"] == "api.alpha.example"
    archive, names = _book(subdomains_xlsx(scan, job_id="SCAN-MIX"))
    assert names == ["Verified Subdomains"]
    assert archive.testzip() is None


def test_workbook_is_one_sheet_and_csv_uses_same_approved_layout():
    scan = {"host": "dead.example", "target": "dead.example", "status": "FAILED",
            "http": {"http_status": None, "https_status": None},
            "dns": {"A": {"values": [], "error": "NXDOMAIN"}}}
    archive, names = _book(host_scan_xlsx(scan))
    assert names == ["Host Scan"]
    _, records = _approved_workbook(host_scan_xlsx(scan))
    assert len(records) == 1 and records[0]["Host"] == "dead.example"
    csv_data = host_scan_csv(scan)
    assert csv_data.startswith(b"\xef\xbb\xbf")
    text = csv_data.decode("utf-8-sig")
    assert text.splitlines()[0] == ",".join(COLUMNS)
    assert len(list(csv.reader(io.StringIO(text)))) == 2
    assert host_scan_pdf(scan).startswith(b"%PDF")


def test_dead_scan_is_one_row_and_never_adds_candidate_rows():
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
    assert names == ["Host Scan"]
    _, records = _approved_workbook(host_scan_xlsx(scan))
    assert len(records) == 1
    row = records[0]
    assert row["Host"] == "gone.example"
    assert row["Status"] == "DEAD"
    counts = host_scan_counts(scan)
    assert counts == {
        "discovered": 1, "verified": 0, "unverified": 0,
        "rejected": 1, "priority": 0, "priority_subset_of_verified": True,
    }


@pytest.mark.parametrize("status,namespace,error,expected", [
    ("TIMEOUT", "PUBLIC DNS", "timeout", "UNVERIFIED"),
    ("PARTIAL", "PUBLIC DNS", "SERVFAIL", "UNVERIFIED"),
    ("CANCELLED", "PUBLIC DNS", "NXDOMAIN", "UNVERIFIED"),
    ("PARTIAL", "PUBLIC DNS", None, "UNVERIFIED"),
])
def test_non_complete_negative_evidence_is_unverified(status, namespace, error, expected):
    from bot.ui.discovery_view import candidate_category as category
    scan = {"host": "x.example", "status": status,
            "dns": {"A": {"values": [], "error": error}},
            "subdomains": {"domain": "x.example", "candidates": [
                {"host": "sub.x.example", "status": "UNVERIFIED",
                 "reason": "DNS negative answer: nxdomain",
                 "namespace": namespace, "error": error, "addresses": []},
            ]}}
    assert category(scan["subdomains"]["candidates"][0]) == "inconclusive"


def test_timeout_is_unverified_never_rejected(monkeypatch):
    scan = _timeout_scan()
    assert candidate_category(scan["subdomains"]["candidates"][0]) == "inconclusive"
    _, records = _approved_workbook(host_scan_xlsx(scan))
    assert len(records) == 1
    row = records[0]
    assert row["Status"] == "UNVERIFIED"
    assert row["HTTP"] == "Not Tested" and row["HTTPS"] == "Not Tested"
    assert row["Subdomains checked"] == "1" and row["Live subdomains"] == "0"
    assert host_scan_counts(scan)["discovered"] == 2
    assert host_scan_counts(scan)["rejected"] == 0
    pdf = _pdf_summary(monkeypatch, scan)
    assert pdf["Total discovered hosts"] == 2
    assert pdf["Rejected hosts"] == 0
    assert pdf["Unverified hosts"] == 2


def test_servfail_is_unverified_never_rejected():
    scan = _servfail_scan()
    assert candidate_category(scan["subdomains"]["candidates"][0]) == "inconclusive"
    _, records = _approved_workbook(host_scan_xlsx(scan))
    assert records[0]["Status"] == "UNVERIFIED"
    expected = {"discovered": 2, "verified": 0, "unverified": 2,
                "rejected": 0, "priority": 0}
    assert host_scan_counts(scan) == {**expected, "priority_subset_of_verified": True}
    assert len(verified_subdomain_rows(scan)) == 0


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
    _, records = _approved_workbook(host_scan_xlsx(scan))
    assert records[0]["Status"] == "UNVERIFIED"
    counts = host_scan_counts(scan)
    assert counts["discovered"] == 2 and counts["rejected"] == 0
    assert len(verified_subdomain_rows(scan)) == 0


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
    _, records = _approved_workbook(host_scan_xlsx(scan))
    row = records[0]
    assert row["HTTP"] == "Not Tested" and row["HTTPS"] == "Not Tested"
    assert row["Status"] == "UNVERIFIED"
    assert host_scan_counts(scan) == {
        "discovered": 2, "verified": 0, "unverified": 2,
        "rejected": 0, "priority": 0, "priority_subset_of_verified": True,
    }


def test_verified_subdomain_exports_only_live_candidates():
    scan = {
        "host": "sample.example", "target": "sample.example", "status": "SUCCESS",
        "dns": {"A": {"values": ["192.0.2.10"]}},
        "http": {"http_status": 200, "https_status": 200},
        "subdomains": {"domain": "sample.example", "candidates": [
            {"host": "www.sample.example", "status": "LIVE",
             "http_status": 200, "dns": {"CNAME": {"values": ["sample.example"]}}},
            {"host": "old.sample.example", "status": "REJECTED", "error": "NXDOMAIN"},
        ]},
    }
    subs = verified_subdomain_rows(scan, job_id="SCAN-WWW")
    assert len(subs) == 1
    www = dict(zip(COLUMNS, subs[0]))
    assert www["Host"] == "www.sample.example"
    assert www["HTTP"] == "200 OK"
    assert www["CNAME"] == "sample.example"
    main = dict(zip(COLUMNS, approved_row(scan, job_id="SCAN-WWW")))
    assert main["Host"] == "sample.example" and main["Live subdomains"] == "1"


def test_root_resolves_while_all_subdomains_are_nxdomain(monkeypatch):
    scan = _root_resolves_all_subs_nxdomain_scan()
    counts = host_scan_counts(scan)
    assert counts == {
        "discovered": 4, "verified": 1, "unverified": 0,
        "rejected": 3, "priority": 0,
        "priority_subset_of_verified": True,
    }
    _, records = _approved_workbook(host_scan_xlsx(scan))
    assert len(records) == 1
    root = records[0]
    assert root["Host"] == "root.example"
    assert root["Status"] == "LIVE"
    assert root["Subdomains checked"] == "3" and root["Live subdomains"] == "0"
    assert len(verified_subdomain_rows(scan)) == 0
    pdf = _pdf_summary(monkeypatch, scan)
    assert pdf["Total discovered hosts"] == 4
    assert pdf["Verified hosts"] == 1
    assert pdf["Rejected hosts"] == 3
    assert pdf["Unverified hosts"] == 0


def test_model_pdf_and_approved_export_share_counts(monkeypatch):
    scan = _root_resolves_all_subs_nxdomain_scan()
    expected = host_scan_counts(scan)
    model = host_report_model(scan, job_id=scan.get("job_id"))
    assert model["counts"] == expected
    rows = _csv_rows(scan, job_id=scan["job_id"])
    assert len(rows) == 1 and rows[0]["Host"] == "root.example"
    pdf = _pdf_summary(monkeypatch, scan, job_id=scan["job_id"])
    assert pdf["Total discovered hosts"] == expected["discovered"]
    assert pdf["Verified hosts"] == expected["verified"]
    assert pdf["Rejected hosts"] == expected["rejected"]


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
    _, records = _approved_workbook(data)
    safe = _by_host(records)["safe.example"]
    assert safe["Server"].startswith("'=HYPERLINK")
    assert safe["Technology"].startswith("'+cmd")
    assert safe["TXT"].startswith("'=1+1")

    csv_text = host_scan_csv(scan).decode("utf-8-sig")
    assert not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", csv_text)
    assert "'=HYPERLINK" in csv_text
    assert ",=HYPERLINK" not in csv_text
    assert "'+cmd" in csv_text
