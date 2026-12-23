"""Validate that PDF, CSV and Excel carry the same report information.

Run:  .venv/bin/python scripts/validate_report_exports.py
Exit code 0 means every cross-format check passed.
"""
import csv
import io
import html
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from reports.csv_report import discovery_csv, host_scan_csv, image_scan_csv  # noqa: E402
from reports.pdf_report import host_scan_pdf  # noqa: E402
from reports.xlsx_report import discovery_xlsx, host_scan_xlsx, image_scan_xlsx  # noqa: E402

OWNER = {"telegram_id": 8001, "username": "owner_one", "display_name": "Owner One"}

SCAN = {
    "host": "alpha.example", "target": "alpha.example", "ip": "192.0.2.1",
    "status": "SUCCESS", "timestamp": "2026-12-17T10:00:00Z",
    "dns": {
        "A": {"values": ["192.0.2.1"], "ttl": 300},
        "TXT": {"values": ["v=spf1 -all"], "ttl": 300},
    },
    "http": {
        "https_status": 200, "http_status": 301,
        "final_url": "https://alpha.example/", "server_header": "Nginx",
        "response_time_ms": 40,
        "redirect": {"redirected": True, "status": 301,
                     "destination": "https://alpha.example/"},
        "security_headers": {"present": ["x-frame-options"], "missing": ["csp"]},
    },
    "ip_intel": {"country": "KE", "hosting": "Example Hosting", "asn": "AS64500"},
    "server_tech": {"technologies": ["nginx"]},
    "cdn": {"provider": "Cloudflare", "classification": "CDN"},
    "subdomains": {"candidates": [
        {"host": "a-very-long-discovered-subdomain-name-for-readability.alpha.example",
         "status": "LIVE", "addresses": ["192.0.2.2"]},
    ]},
    "errors": ["registration lookup timed out"],
}

IMAGE = {
    "image_scan_id": "IMG-1", "filename": "shot.png", "status": "COMPLETED",
    "created_at": "2026-12-17T10:00:00Z", "finished_at": "2026-12-17T10:01:00Z",
    "width": 1280, "height": 720,
    "targets": [
        {"target_number": 1, "normalized": "api.example.com",
         "original": "https://api.example.com/x", "host_type": "subdomain",
         "root_domain": "example.com", "path": "/x", "confidence": 0.97,
         "validation": "VALID", "classification": "PUBLIC NAME", "selected": True},
        {"target_number": 2, "normalized": "203.0.113.25",
         "original": "203.0.113.25", "host_type": "ipv4", "root_domain": None,
         "path": "", "confidence": 0.9, "validation": "VALID",
         "classification": "PUBLIC IP", "selected": True},
    ],
    "links": [
        {"kind": "HOST_SCAN", "reference": "SCAN-1", "target": "api.example.com",
         "status": "COMPLETED", "created_at": "2026-12-17T10:02:00Z"},
        {"kind": "DISCOVERY", "reference": "SCAN-2", "target": "example.com",
         "status": "FAILED", "created_at": "2026-12-17T10:03:00Z"},
    ],
    "extracted_text": "https://api.example.com/x\n203.0.113.25",
}

DISCOVERY = {
    "job_id": "SCAN-DISC-1", "domain": "example.com", "status": "COMPLETED",
    "timestamp": "2026-12-17T09:00:00Z", "finished_at": "2026-12-17T09:02:00Z",
    "discovery": {
        "domain": "example.com",
        "candidates": [
            {"host": "www.example.com", "status": "LIVE",
             "addresses": ["203.0.113.5"], "sources": ["crtsh"],
             "priority": True, "http_status": 200},
            {"host": "old.example.com", "status": "UNRESOLVED",
             "addresses": [], "sources": ["dns"], "error": "NXDOMAIN"},
        ],
        "rejected": [{"host": "gone.example.com", "reason": "no record"}],
    },
}

BRAND_STRINGS = (
    "DEIZZEN HOSTINTEL", "POWERED BY DEIZZEN 001", "Prepared by", "DEIZZEN",
    "011 448 9522", "@deizzen", "@deizzen001", "Project owner", "Deizzen",
    "Team Deizzen",
)


def csv_rows(data):
    return list(csv.reader(io.StringIO(data.decode("utf-8-sig"))))


def xlsx_parts(data):
    archive = zipfile.ZipFile(io.BytesIO(data))
    assert archive.testzip() is None
    workbook = archive.read("xl/workbook.xml").decode("utf-8")
    names = [html.unescape(name) for name in re.findall(r'<sheet name="([^"]+)"', workbook)]
    xml = "\n".join(
        archive.read(name).decode("utf-8", "ignore")
        for name in archive.namelist() if name.startswith("xl/worksheets/")
    )
    return names, xml


def check(label, condition, failures, detail=""):
    if not condition:
        failures.append("%s: %s" % (label, detail))


def main():
    failures = []
    host_pdf = host_scan_pdf(SCAN, job_id="SCAN-X", owner=OWNER)
    host_csv = host_scan_csv(SCAN, job_id="SCAN-X", owner=OWNER)
    host_xlsx = host_scan_xlsx(SCAN, job_id="SCAN-X", owner=OWNER)
    check("host pdf opens", host_pdf[:4] == b"%PDF" and len(host_pdf) > 5000, failures)
    host_csv_text = host_csv.decode("utf-8-sig")
    host_csv_rows = csv_rows(host_csv)
    names, host_xlsx_xml = xlsx_parts(host_xlsx)
    check("host xlsx sheets", names[0] == "Scan Summary" and names[1] == "Host Inventory"
          and "Subdomain Inventory" in names and "Verified Hosts" in names
          and names[-1] == "Metadata", failures, str(names))
    pdf_text = host_pdf.decode("latin-1")

    # PDF findings that must also be present in CSV and Excel.
    long_subdomain = "a-very-long-discovered-subdomain-name-for-readability.alpha.example"
    for value in (
        "alpha.example", "SCAN-X", "AS64500", "Cloudflare",
        "Nginx", "registration lookup timed out", long_subdomain,
        "v=spf1 -all",
    ):
        check("host pdf value %s" % value, value in pdf_text or value.encode() in host_pdf, failures)
        check("host csv value %s" % value, value in host_csv_text, failures)
    for value in (
        "alpha.example", "SCAN-X", "Nginx", long_subdomain,
        "v=spf1 -all", "192.0.2.1", "200 OK", "301 Moved Permanently",
    ):
        check("host xlsx value %s" % value, value in host_xlsx_xml, failures)
    check("host pdf executive summary", "EXECUTIVE SUMMARY" in pdf_text, failures)
    check("host csv executive summary", "EXECUTIVE SUMMARY" in host_csv_text, failures)
    check("host xlsx scan summary",
          "Scan Target" in host_xlsx_xml and "Total Discovered Hosts" in host_xlsx_xml
          and "Classification" in host_xlsx_xml, failures)
    # Every row of the shared report model is present in CSV.  Excel uses the
    # structured inventory tables built from the same scan objects.
    from reports.branding import export_text
    from reports.report_model import host_report_model
    host_model = host_report_model(SCAN, job_id="SCAN-X", owner=OWNER)
    for section in host_model["sections"]:
        for _label, value in section["rows"]:
            text = export_text(str(value))
            if len(text) < 3 or text == "-":
                continue
            check("host csv model value %s" % text[:30], text in host_csv_text, failures)
    for header in (
        "No.", "Hostname", "IP Address", "Record Type", "HTTP Status",
        "HTTPS Status", "Server", "Web Technology", "Classification",
        "Verification Status",
    ):
        check("host xlsx inventory header %s" % header, header in host_xlsx_xml, failures)
    for header in (
        "Subdomain", "Parent Domain", "DNS Status", "Verification Status",
    ):
        check("host xlsx subdomain header %s" % header, header in host_xlsx_xml, failures)
    check("host xlsx rejected sheet absent without rejects",
          "Rejected Hosts" not in names, failures, str(names))
    check("host xlsx priority sheet absent without priority",
          "Priority Hosts" not in names, failures, str(names))
    for value in BRAND_STRINGS:
        check("host pdf branding %s" % value, value.casefold() in pdf_text.casefold(), failures)
        check("host csv branding %s" % value, value.casefold() in host_csv_text.casefold(), failures)
        check("host xlsx branding %s" % value, value.casefold() in host_xlsx_xml.casefold(), failures)
    # Registry table keeps the agreed horizontal columns in order.
    header = host_csv_rows[0]
    order = ["No.", "Host", "IP", "HTTP", "Server", "System", "CDN", "Subdomains", "Date"]
    check("host csv registry order", [header.index(h) for h in order] == sorted(header.index(h) for h in order), failures, str(header))
    registry = [row for row in host_csv_rows[1:] if row[0] == "HOST REGISTRY"]
    check("host csv registry row", len(registry) == 1, failures)
    if registry:
        check("host csv host full", registry[0][header.index("Host")] == "alpha.example", failures)
        check("host csv subdomain full",
              "a-very-long-discovered-subdomain-name-for-readability.alpha.example"
              in registry[0][header.index("Subdomains")], failures)
        check("host csv no internal scan_type column", "scan_type" not in header, failures)
    check("host csv report sections",
          {"REPORT INFORMATION", "EXECUTIVE SUMMARY", "FINAL CLASSIFICATION & CONCLUSION"}
          <= {row[0] for row in host_csv_rows[1:]}, failures)
    check("host xlsx verified sheet", "Verified Hosts" in names, failures, str(names))
    check("host xlsx no stacked detail sheets",
          "Host Details" not in names and "Findings" not in names
          and "Final Classification" not in names, failures, str(names))

    # Image report cross-format checks.
    image_pdf_model = __import__("reports.report_model", fromlist=["image_report_model"]).image_report_model(
        IMAGE, owner=OWNER,
    )
    image_csv = image_scan_csv(IMAGE, owner=OWNER).decode("utf-8-sig")
    image_rows = csv_rows(image_scan_csv(IMAGE, owner=OWNER))
    image_names, image_xlsx_xml = xlsx_parts(image_scan_xlsx(IMAGE, owner=OWNER))
    check("image xlsx metadata last", image_names[-1] == "Metadata", failures, str(image_names))
    image_sections = {row[0] for row in image_rows[1:]}
    for section in (
        "REPORT INFORMATION", "GENERAL INFORMATION", "SCAN STATISTICS",
        "EXTRACTED TARGETS", "ROOT-DOMAIN CLASSIFICATION", "HOST INVESTIGATION",
        "SUBDOMAIN DISCOVERY", "FAILED & PARTIAL INVESTIGATIONS",
        "FINAL SUMMARY", "EXTRACTED OCR TEXT",
    ):
        check("image csv section %s" % section, section in image_sections, failures)
        check("image model section %s" % section,
              section in [t for t, _h, _r in image_pdf_model["sections"]], failures)
        check("image xlsx section %s" % section.title(),
              any(section.title().casefold() in name.casefold() or name.casefold() in section.title().casefold()
                  for name in image_names[:-1]), failures, str(image_names))
    for value in ("api.example.com", "203.0.113.25", "SCAN-1", "SCAN-2", "FAILED"):
        check("image csv value %s" % value, value in image_csv, failures)
        check("image xlsx value %s" % value, value in image_xlsx_xml, failures)
    for value in BRAND_STRINGS:
        check("image csv branding %s" % value, value.casefold() in image_csv.casefold(), failures)
        check("image xlsx branding %s" % value, value.casefold() in image_xlsx_xml.casefold(), failures)
    check("image csv no OCR evidence dump", "OCR Evidence" not in image_csv, failures)

    # Discovery workbook keeps the six-sheet contract; CSV carries branding.
    disc_csv = discovery_csv(DISCOVERY, owner=OWNER).decode("utf-8-sig")
    disc_names, disc_xml = xlsx_parts(discovery_xlsx(DISCOVERY, owner=OWNER))
    check("discovery xlsx sheets", disc_names == [
        "Overview", "Verified Hosts", "Priority Hosts", "Unverified Hosts",
        "Rejected Hosts", "Metadata",
    ], failures, str(disc_names))
    for value in ("example.com", "www.example.com", "old.example.com", "gone.example.com"):
        check("discovery csv value %s" % value, value in disc_csv, failures)
        check("discovery xlsx value %s" % value, value in disc_xml, failures)
    for value in BRAND_STRINGS:
        check("discovery csv branding %s" % value, value in disc_csv, failures)
        check("discovery xlsx branding %s" % value, value in disc_xml, failures)

    if failures:
        print("FAILED %d checks" % len(failures))
        for item in failures[:40]:
            print(" -", item)
        return 1
    print("PASS: host, image and discovery PDF/CSV/Excel report content checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
