"""Generate PDF, Excel and CSV samples from one scan for acceptance review."""
import json
import os

from reports.csv_report import host_scan_csv
from reports.pdf_report import host_scan_pdf
from reports.xlsx_report import host_scan_xlsx

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "acceptance_samples")

SAMPLE_SCAN = {
    "host": "sample.example", "target": "sample.example", "job_id": "SCAN-ACCEPT-001",
    "status": "SUCCESS", "timestamp": "2026-12-23T12:00:00Z",
    "started_at": "2026-12-23T11:59:00Z", "completed_at": "2026-12-23T12:00:00Z",
    "ip": "203.0.113.10", "classification": "WORKING / REACHABLE",
    "report_notes": "📤 Export ready ✅ Verified",
    "dns": {
        "A": {"values": ["203.0.113.10"], "ttl": 300},
        "MX": {"values": ["10 mail.sample.example"]},
        "NS": {"values": ["ns1.sample.example", "ns2.sample.example"]},
        "TXT": {"values": ["v=spf1 -all"]},
    },
    "http": {
        "http_status": 301, "https_status": 200, "server_header": "nginx",
        "final_url": "https://sample.example/", "redirect_chain": ["https://sample.example/"],
        "content_type": "text/html", "response_time_ms": 42, "errors": [],
        "security_headers": {"present": ["x-frame-options"], "missing": ["csp"]},
    },
    "tls": {"issuer": "Test CA", "not_after": "2027-12-23", "version": "TLSv1.3"},
    "server_tech": {"technologies": ["nginx", "php"]},
    "cdn": {"provider": "Cloudflare"},
    "ports": {"open": [{"port": 80, "status": "OPEN"}, {"port": 443, "status": "OPEN"}]},
    "subdomains": {"domain": "sample.example", "candidates": [
        {"host": "www.sample.example", "status": "LIVE", "addresses": ["203.0.113.10"],
         "dns": {"CNAME": {"values": ["sample.example"]}}, "http_status": 200},
        {"host": "api.sample.example", "status": "UNVERIFIED", "addresses": [],
         "http": {"attempts": [{"scheme": "https", "error": "timeout"}]}},
        {"host": "dead.sample.example", "status": "REJECTED",
         "namespace": "PUBLIC DNS", "error": "NXDOMAIN"},
    ]},
    "errors": [],
}


def main():
    os.makedirs(OUT, exist_ok=True)
    owner = {"telegram_id": 1001, "username": "sample_owner"}
    paths = {
        "pdf": os.path.join(OUT, "scan_sample.pdf"),
        "xlsx": os.path.join(OUT, "scan_sample.xlsx"),
        "csv": os.path.join(OUT, "scan_sample.csv"),
    }
    with open(paths["pdf"], "wb") as fh:
        fh.write(host_scan_pdf(SAMPLE_SCAN, job_id="SCAN-ACCEPT-001", owner=owner))
    with open(paths["xlsx"], "wb") as fh:
        fh.write(host_scan_xlsx(SAMPLE_SCAN, job_id="SCAN-ACCEPT-001", owner=owner))
    with open(paths["csv"], "wb") as fh:
        fh.write(host_scan_csv(SAMPLE_SCAN, job_id="SCAN-ACCEPT-001", owner=owner))
    with open(os.path.join(OUT, "scan_sample.json"), "w", encoding="utf-8") as fh:
        json.dump(SAMPLE_SCAN, fh, indent=2)
    print(json.dumps({k: os.path.getsize(v) for k, v in paths.items()}))


if __name__ == "__main__":
    main()
