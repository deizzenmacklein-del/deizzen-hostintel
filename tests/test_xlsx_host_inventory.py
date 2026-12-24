"""Canonical host workbook regressions for DEIZZEN HOSTINTEL exports.

The first worksheet is ``Hosts`` with the fixed 23-column model shared by CSV,
Excel and the PDF data model.  These tests read the real generated XLSX XML and
restore the coverage removed when the workbook moved to the canonical table:
timeout/SERVFAIL/interrupted/skipped-HTTP evidence, count reconciliation across
PDF/Excel/CSV, inventory count invariants, and formula/control-character safety.
"""
import csv
import io
import re
import xml.etree.ElementTree as ET
import zipfile

import pytest

from bot.ui.discovery_view import candidate_category
from reports.csv_report import host_scan_csv
from reports.host_table import HOST_TABLE_COLUMNS, build_host_table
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


def _sheet(archive, names, title):
    for index, name in enumerate(names, start=1):
        if name == title:
            return archive.read("xl/worksheets/sheet%d.xml" % index).decode("utf-8")
    raise AssertionError("Sheet not found: %s in %s" % (title, names))


def _host_table(data):
    archive, names = _book(data)
    assert names[0] == "Hosts"
    assert names[-1] == "Metadata"
    sheet = _sheet(archive, names, "Hosts")
    rows = _rows(sheet)
    header = rows[0]
    assert header == HOST_TABLE_COLUMNS
    records = []
    for row in rows[1:]:
        assert len(row) == len(header)
        records.append(dict(zip(header, row)))
    return sheet, records


def _by_host(records):
    return {record["Host"]: record for record in records}


def _counts_from_rows(rows, state_key="Verification"):
    counts = {
        "discovered": len(rows), "verified": 0, "unverified": 0,
        "rejected": 0, "priority": 0,
    }
    for row in rows:
        state = str(row.get(state_key) or "").upper()
        assert state in ("VERIFIED", "UNVERIFIED", "REJECTED"), state
        counts[state.lower()] += 1
    return counts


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


def test_partial_pinnovatech_workbook_preserves_counts_and_each_candidate_row():
    scan = _pinnovatech_scan()
    data = host_scan_xlsx(scan, job_id="SCAN-83ece0a9db")
    archive, names = _book(data)
    assert names[0] == "Hosts" and names[-1] == "Metadata"
    assert "Host Inventory" not in names
    assert "Scan Summary" not in names
    assert "Rejected Hosts" not in names and "Verified Hosts" not in names
    assert "Subdomain Inventory" not in names
    sheet, records = _host_table(data)
    assert len(records) == 25
    assert [record["No."] for record in records] == list(range(1, 26))
    by_host = _by_host(records)
    main = by_host["pinnovatech.net"]
    assert main["Subdomain count"] == 24
    assert main["IP addresses"] == "-" and main["Record type"] == "-"
    assert main["HTTP"] == "Not Tested" and main["HTTPS"] == "Not Tested"
    # PARTIAL with no independent public-resolver NXDOMAIN comparison stays
    # inconclusive/unverified under the canonical verification contract.
    assert main["Classification"] == "INCONCLUSIVE"
    assert main["Verification"] == "UNVERIFIED"
    for index in range(1, 25):
        host = "sub%d.pinnovatech.net" % index
        row = by_host[host]
        assert row["IP addresses"] == "198.51.100.%d" % index
        assert row["Record type"] == "A"
        # Candidate rows never inherit root DNS records.
        for column in ("CNAME", "MX", "NS", "TXT"):
            assert row[column] == "-", (host, column)
        assert row["Verification"] == "UNVERIFIED"
        assert row["HTTP"] == "Not Tested"
        assert row["HTTPS"] == "Not Tested"
        assert row["Subdomain count"] == "-"
        assert "," not in row["Host"]

    counts = host_scan_counts(scan)
    assert counts == {
        "discovered": 25, "verified": 0, "unverified": 25,
        "rejected": 0, "priority": 0, "priority_subset_of_verified": True,
    }
    assert sum(1 for row in records if row["Verification"] == "UNVERIFIED") == 25
    assert sum(1 for row in records if row["Verification"] == "REJECTED") == 0
    assert _counts_from_rows(records) == {
        "discovered": 25, "verified": 0, "unverified": 25,
        "rejected": 0, "priority": 0,
    }
    assert 'state="frozen"' in sheet and "autoFilter" in sheet
    assert "mergeCells" not in sheet
    assert "wrapText" in archive.read("xl/styles.xml").decode("utf-8")
    for title in names:
        assert "<mergeCells" not in _sheet(archive, names, title)


def test_mixed_scan_distributes_host_and_subdomain_properties_by_column():
    scan = _mixed_scan()
    data = host_scan_xlsx(scan, job_id="SCAN-MIX")
    sheet, records = _host_table(data)
    root = records[0]
    assert root["Host"] == "alpha.example" and root["IP addresses"] == "192.0.2.1"
    assert root["MX"] == "10 mail.alpha.example"
    assert root["HTTP"] == "200 OK" and root["HTTPS"] == "301 Moved Permanently"
    assert root["Server"] == "Nginx"
    assert root["Subdomain count"] == 2
    api = _by_host(records)["api.alpha.example"]
    assert api["Parent domain"] == "alpha.example"
    assert api["CNAME"] == "alpha.example" and api["Record type"] == "CNAME"
    assert api["Subdomain count"] == "-"
    assert api["HTTP"] == "200 OK" and api["HTTPS"] == "Not Tested"
    assert api["MX"] == "-" and api["NS"] == "-" and api["TXT"] == "-"
    rejected = _by_host(records)["old.alpha.example"]
    assert rejected["Verification"] == "REJECTED"
    assert rejected["Classification"] == "REJECTED"
    assert "Subdomain Inventory" not in _book(data)[1]
    assert "Rejected Hosts" not in _book(data)[1]
    counts = _counts_from_rows(records)
    assert counts == {"discovered": 3, "verified": 2, "unverified": 0,
                      "rejected": 1, "priority": 0}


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
    assert names[0] == "Hosts" and names[-1] == "Metadata"
    assert "Rejected Hosts" not in names
    assert "Subdomain Inventory" not in names
    assert "Verified Hosts" not in names
    assert "Priority Hosts" not in names
    _, records = _host_table(host_scan_xlsx(scan))
    assert len(records) == 1
    row = records[0]
    assert row["Host"] == "gone.example"
    assert row["Verification"] == "REJECTED"
    assert row["Classification"] == "DEAD / NON-RESOLVING"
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
    scan = {"host": "x.example", "status": status,
            "dns": {"A": {"values": [], "error": error}},
            "subdomains": {"domain": "x.example", "candidates": [
                {"host": "sub.x.example", "status": "UNVERIFIED",
                 "reason": "DNS negative answer: nxdomain",
                 "namespace": namespace, "error": error, "addresses": []},
            ]}}
    columns, rows = build_host_table(scan)
    record = dict(zip(columns, rows[1]))
    assert record["Verification"] == expected
    assert record["Classification"] != "REJECTED"


def test_timeout_is_unverified_never_rejected(monkeypatch):
    scan = _timeout_scan()
    assert candidate_category(scan["subdomains"]["candidates"][0]) == "inconclusive"
    data = host_scan_xlsx(scan)
    archive, names = _book(data)
    assert "Rejected Hosts" not in names
    assert "Verified Hosts" not in names
    _, records = _host_table(data)
    assert {row["Verification"] for row in records} == {"UNVERIFIED"}
    assert all(row["HTTP"] == "Not Tested" for row in records)
    assert all(row["HTTPS"] == "Not Tested" for row in records)
    assert all("REJECT" not in row["Classification"].upper() for row in records)
    assert records[0]["Classification"] == "INCONCLUSIVE"
    assert records[1]["Classification"] == "INCONCLUSIVE - no confirmed response"
    expected = {"discovered": 2, "verified": 0, "unverified": 2,
                "rejected": 0, "priority": 0}
    assert host_scan_counts(scan)["discovered"] == 2
    assert host_scan_counts(scan)["rejected"] == 0
    assert _counts_from_rows(records) == expected
    assert _counts_from_rows(_csv_rows(scan)) == expected
    pdf = _pdf_summary(monkeypatch, scan)
    assert pdf["Total discovered hosts"] == 2
    assert pdf["Rejected hosts"] == 0
    assert pdf["Unverified hosts"] == 2


def test_servfail_is_unverified_never_rejected():
    scan = _servfail_scan()
    assert candidate_category(scan["subdomains"]["candidates"][0]) == "inconclusive"
    archive, names = _book(host_scan_xlsx(scan))
    assert "Rejected Hosts" not in names and "Verified Hosts" not in names
    _, records = _host_table(host_scan_xlsx(scan))
    assert {row["Verification"] for row in records} == {"UNVERIFIED"}
    assert records[0]["Classification"] == "INCONCLUSIVE"
    assert all("REJECT" not in row["Classification"].upper() for row in records)
    expected = {"discovered": 2, "verified": 0, "unverified": 2,
                "rejected": 0, "priority": 0}
    assert _counts_from_rows(records) == expected
    assert _counts_from_rows(_csv_rows(scan)) == expected
    assert host_scan_counts(scan) == {
        **expected, "priority_subset_of_verified": True,
    }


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
    _, records = _host_table(host_scan_xlsx(scan))
    assert {row["Verification"] for row in records} == {"UNVERIFIED"}
    assert records[0]["Classification"] == "INCONCLUSIVE"
    counts = host_scan_counts(scan)
    assert counts["discovered"] == 2 and counts["rejected"] == 0
    assert _counts_from_rows(records)["unverified"] == 2
    assert _counts_from_rows(_csv_rows(scan))["unverified"] == 2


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
    assert "Rejected Hosts" not in names and "Verified Hosts" not in names
    _, records = _host_table(host_scan_xlsx(scan))
    assert all(row["HTTP"] == "Not Tested" for row in records)
    assert all(row["HTTPS"] == "Not Tested" for row in records)
    assert all(row["Verification"] == "UNVERIFIED" for row in records)
    assert records[0]["Classification"] == "DNS RESOLVED / HTTP UNAVAILABLE"
    assert host_scan_counts(scan) == {
        "discovered": 2, "verified": 0, "unverified": 2,
        "rejected": 0, "priority": 0, "priority_subset_of_verified": True,
    }
    assert _counts_from_rows(_csv_rows(scan))["unverified"] == 2


def test_candidate_top_level_http_status_is_exported():
    scan = {
        "host": "sample.example", "target": "sample.example", "status": "SUCCESS",
        "dns": {"A": {"values": ["192.0.2.10"]}},
        "http": {"http_status": 200, "https_status": 200},
        "subdomains": {"domain": "sample.example", "candidates": [
            {"host": "www.sample.example", "status": "LIVE",
             "http_status": 200, "dns": {"CNAME": {"values": ["sample.example"]}}},
        ]},
    }
    _, records = _host_table(host_scan_xlsx(scan, job_id="SCAN-WWW"))
    www = _by_host(records)["www.sample.example"]
    assert www["HTTP"] == "200 OK"
    assert www["HTTPS"] == "Not Tested"
    csv_row = next(row for row in _csv_rows(scan) if row["Host"] == "www.sample.example")
    assert csv_row["HTTP"] == "200 OK"


def test_root_resolves_while_all_subdomains_are_nxdomain(monkeypatch):
    scan = _root_resolves_all_subs_nxdomain_scan()
    counts = host_scan_counts(scan)
    assert counts == {
        "discovered": 4, "verified": 1, "unverified": 0,
        "rejected": 3, "priority": 0,
        "priority_subset_of_verified": True,
    }
    archive, names = _book(host_scan_xlsx(scan))
    assert "Rejected Hosts" not in names
    _, records = _host_table(host_scan_xlsx(scan))
    by_host = _by_host(records)
    root = by_host["root.example"]
    assert root["Verification"] == "VERIFIED" and root["Subdomain count"] == 3
    children = [row for name, row in by_host.items() if name.endswith(".root.example")]
    assert len(children) == 3
    assert all(child["Verification"] == "REJECTED" for child in children)
    assert all(child["Classification"] == "REJECTED" for child in children)
    expected = {"discovered": 4, "verified": 1, "unverified": 0,
                "rejected": 3, "priority": 0}
    assert _counts_from_rows(records) == expected
    assert _counts_from_rows(_csv_rows(scan)) == expected
    pdf = _pdf_summary(monkeypatch, scan)
    assert pdf["Total discovered hosts"] == 4
    assert pdf["Verified hosts"] == 1
    assert pdf["Rejected hosts"] == 3
    assert pdf["Unverified hosts"] == 0


def test_counts_are_identical_for_model_csv_pdf_and_xlsx(monkeypatch):
    scan = _root_resolves_all_subs_nxdomain_scan()
    expected = host_scan_counts(scan)
    model = host_report_model(scan, job_id=scan.get("job_id"))
    assert model["counts"] == expected
    _, records = _host_table(host_scan_xlsx(scan, job_id=scan["job_id"]))
    csv_rows = _csv_rows(scan, job_id=scan["job_id"])
    assert len(records) == len(csv_rows) == 4
    assert [r["Host"] for r in records] == [r["Host"] for r in csv_rows]
    expected_rows = {
        "discovered": expected["discovered"], "verified": expected["verified"],
        "unverified": expected["unverified"], "rejected": expected["rejected"],
        "priority": 0,
    }
    assert _counts_from_rows(records) == expected_rows
    assert _counts_from_rows(csv_rows) == expected_rows
    pdf = _pdf_summary(monkeypatch, scan, job_id=scan["job_id"])
    assert pdf["Total discovered hosts"] == expected["discovered"]
    assert pdf["Verified hosts"] == expected["verified"]
    assert pdf["Priority hosts"] == expected["priority"]
    assert pdf["Unverified hosts"] == expected["unverified"]
    assert pdf["Rejected hosts"] == expected["rejected"]
    assert pdf["Priority is a subset of verified"] == "YES"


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
    _, records = _host_table(data)
    by_host = _by_host(records)
    safe = by_host["safe.example"]
    assert safe["Server"].startswith("'=HYPERLINK")
    assert safe["Technology"].startswith("'+cmd")
    assert safe["TXT"].startswith("'=1+1")
    bad = next(row for name, row in by_host.items() if name.startswith("bad"))
    assert bad["Server"].startswith("'@SUM")
    assert "\x00" not in bad["Host"]
    dns_xml = _sheet(archive, names, "DNS Records")
    dns_rows = _rows(dns_xml)
    assert any(str(cell).startswith("'=1+1") for row in dns_rows[1:] for cell in row)

    csv_text = host_scan_csv(scan).decode("utf-8-sig")
    assert not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", csv_text)
    assert "'=HYPERLINK" in csv_text
    assert ",=HYPERLINK" not in csv_text
    assert "'+cmd" in csv_text
