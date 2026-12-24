"""One shared report representation for PDF, CSV and Excel exports.

The PDF report is the reference.  This module selects the same report
information, executive summary, findings, final classification and branding
for every format.  Renderers (``pdf_report``, ``csv_report``, ``xlsx_report``)
only change presentation; they do not choose or invent fields.
"""
from datetime import datetime, timezone

from reports.branding import (
    BRAND,
    CONTACT_PHONE,
    POWERED_BY,
    PREPARED_BY,
    TELEGRAM_USERNAME,
    WHATSAPP,
    WHATSAPP_USERNAME,
    owner_label,
)

# The report order used by the PDF: findings first, classification next,
# report information and branding at the end.
HOST_SECTION_ORDER = (
    "summary", "dns", "http", "redirect", "ip", "tech", "cdn",
    "tls", "ports", "security", "related", "dnssec", "perf",
    "response", "hotspot",
)

PROJECT_OWNER = "Deizzen"
DEVELOPED_BY = "Team Deizzen"


def _now():
    return datetime.now(timezone.utc).isoformat()


def report_information_rows(owner=None, scan_type=None, reference=None,
                            generated_at=None):
    """Document identity, owner and contact rows shared by every format."""
    return [
        ("Brand", BRAND),
        ("Prepared by", PREPARED_BY),
        ("Report owner", owner_label(owner) if owner is not None else "Account not available"),
        ("Scan type", scan_type or "-"),
        ("Reference", reference or "-"),
        ("Contact phone", CONTACT_PHONE),
        ("Telegram", TELEGRAM_USERNAME),
        ("WhatsApp", "%s (%s)" % (WHATSAPP, WHATSAPP_USERNAME)),
    ]


def attribution_rows():
    """Closing attribution used at the end of every report file."""
    return [
        ("Project owner", PROJECT_OWNER),
        ("Developed by", DEVELOPED_BY),
        ("Powered by", POWERED_BY + " - " + BRAND),
    ]


def branding_information_rows(owner=None, scan_type=None, reference=None,
                              generated_at=None):
    """Full identification block for CSV and Excel document information."""
    rows = report_information_rows(owner, scan_type, reference, generated_at)
    rows.append(("Generated at", generated_at or _now()))
    rows.extend(attribution_rows())
    return rows


# --- Host Scanner ------------------------------------------------------------

def _short(value):
    if value is None:
        return "-"
    if isinstance(value, (list, tuple, set)):
        text = ", ".join(str(item) for item in value if str(item).strip())
        return text or "-"
    if isinstance(value, dict):
        text = ", ".join("%s: %s" % (key, val) for key, val in value.items()
                         if str(val).strip())
        return text or "-"
    text = str(value).strip()
    return text or "-"


def host_executive_rows(scan, reference=None):
    from reports.inventory_counts import host_scan_counts

    scan = scan or {}
    target = scan.get("host") or scan.get("target") or "-"
    counts = host_scan_counts(scan)
    return [
        ("Target", target),
        ("Scan reference", reference or scan.get("job_id") or "-"),
        ("Scan status", scan.get("status") or "Not Recorded"),
        ("Scan time", scan.get("timestamp") or scan.get("started_at") or "-"),
        ("Total discovered hosts", counts["discovered"]),
        ("Verified hosts", counts["verified"]),
        ("Priority hosts", counts["priority"]),
        ("Unverified hosts", counts["unverified"]),
        ("Rejected hosts", counts["rejected"]),
        ("Priority is a subset of verified",
         "YES" if counts["priority_subset_of_verified"] else "NO"),
    ]


def host_stats(scan):
    """Headline values shown in the PDF executive summary cards."""
    from reports.pdf_report import _addresses, _short_addresses, _state

    scan = scan or {}
    http = scan.get("http") or {}
    dns = scan.get("dns") or {}
    state = _state(scan)
    addresses = _addresses(dns) or ([scan.get("ip")] if scan.get("ip") else [])
    code = http.get("https_status")
    if code is None:
        code = http.get("http_status")
    response = http.get("response_time_ms")
    return [
        ("Status", state),
        ("IP address", _short_addresses(addresses)),
        ("HTTP", str(code) if code is not None else "-"),
        ("Response", "%s ms" % response if response is not None else "-"),
    ]


def display_value(value):
    """Readable value text shared by every format (same rule as the PDF)."""
    if value is None:
        return "-"
    if isinstance(value, (list, tuple, set)):
        text = ", ".join(str(item) for item in value if str(item).strip())
        return text or "-"
    if isinstance(value, dict):
        text = ", ".join("%s: %s" % (key, val) for key, val in value.items()
                         if str(val).strip())
        return text or "-"
    text = str(value).strip()
    return text or "-"


def host_findings_sections(scan):
    """Ordered findings sections, identical to the PDF report sections."""
    from bot.ui.host_report import section_definitions

    scan = scan or {}
    available = {
        item["key"]: item for item in section_definitions(scan, full=True)
        if item.get("available")
    }
    sections = []
    for key in HOST_SECTION_ORDER:
        section = available.get(key)
        if not section:
            continue
        rows = []
        for kind, label, value in section.get("rows") or []:
            if value in (None, "", [], {}):
                continue
            if kind == "field":
                rows.append((str(label), display_value(value)))
            elif kind == "bullet":
                rows.append(("Finding", display_value(value)))
            elif kind == "note":
                rows.append(("Note", display_value(value)))
        if rows:
            sections.append({
                "key": key,
                "emoji": section.get("emoji", ""),
                "name": section.get("title") or key,
                "title": ("%s %s" % (section.get("emoji", ""), section.get("title") or key)).strip(),
                "rows": rows,
            })
    return sections


def host_warnings(scan):
    scan = scan or {}
    errors = [
        str(error) for error in
        list(scan.get("errors") or []) + list((scan.get("http") or {}).get("errors") or [])
        if str(error).strip()
    ]
    return list(dict.fromkeys(errors))


def host_final_classification(scan):
    scan = scan or {}
    http = scan.get("http") or {}
    try:
        from bot.handlers.scan_nav import host_classification
        classification = host_classification(scan)
    except Exception:
        classification = scan.get("classification") or scan.get("status") or "INCONCLUSIVE"
    result = scan.get("status") or scan.get("result") or classification
    evidence = []
    if http.get("https_status") is not None:
        evidence.append("HTTPS %s" % http.get("https_status"))
    if http.get("http_status") is not None:
        evidence.append("HTTP %s" % http.get("http_status"))
    conclusion = (
        "The host is reachable and classified from observed scan evidence."
        if classification and "WORKING" in str(classification).upper()
        else "The classification follows the recorded HTTP, DNS and scanner evidence."
    )
    return [
        ("Classification", classification),
        ("Scan result", result),
        ("Observed HTTP evidence", ", ".join(evidence) or "Not tested"),
        ("Conclusion", conclusion),
    ]


def host_report_model(scan, job_id=None, owner=None, scan_type="Host Scanner",
                      generated_at=None):
    """Return the complete shared report representation for a Host Scanner result."""
    from reports.csv_report import host_registry_table

    scan = scan or {}
    generated = generated_at or _now()
    target = (
        scan.get("host") or scan.get("target") or scan.get("hostname")
        or scan.get("endpoint") or "-"
    )
    reference = job_id or scan.get("job_id") or "-"
    headers, registry_rows = host_registry_table(scan, job_id=job_id, scan_type=scan_type)
    from reports.host_table import build_host_table
    host_columns, host_rows = build_host_table(
        scan, job_id=job_id, scan_type=scan_type, generated_at=generated,
    )
    return {
        "report_type": "Host Intelligence Report",
        "title": "DEIZZEN HOSTINTEL HOST INTELLIGENCE REPORT",
        "target": target,
        "reference": reference,
        "scan_type": scan_type or "Host Scanner",
        "generated_at": generated,
        "information": report_information_rows(
            owner=owner, scan_type=scan_type or "Host Scanner",
            reference=reference, generated_at=generated,
        ),
        "branding": branding_information_rows(
            owner=owner, scan_type=scan_type or "Host Scanner",
            reference=reference, generated_at=generated,
        ),
        "executive_summary": host_executive_rows(scan, reference=reference),
        "counts": __import__(
            "reports.inventory_counts", fromlist=["host_scan_counts"]
        ).host_scan_counts(scan),
        "stats": host_stats(scan),
        "registry": (headers, registry_rows),
        "host_table": {"columns": host_columns, "rows": host_rows},
        "sections": host_findings_sections(scan),
        "warnings": host_warnings(scan),
        "final_classification": host_final_classification(scan),
    }


# --- Image Scanner -----------------------------------------------------------

def image_general_rows(scan):
    scan = scan or {}
    return [
        ("Scan reference", scan.get("image_scan_id") or "-"),
        ("Scan date", scan.get("created_at") or "Data unavailable"),
        ("Completed", scan.get("finished_at") or "Not completed"),
        ("Overall status", scan.get("status") or "-"),
        ("Image", scan.get("filename") or "image"),
        ("Image size", "%s x %s" % (scan.get("width") or "-", scan.get("height") or "-")),
    ]


def image_statistics_rows(scan):
    from image_scanner.targets import discovery_roots

    scan = scan or {}
    targets = scan.get("targets") or []
    links = scan.get("links") or []
    text = scan.get("extracted_text") or ""
    hostnames = len([t for t in targets if t.get("host_type") in (
        "hostname", "subdomain", "root domain",
    )])
    urls = len([t for t in targets if t.get("path") or str(t.get("original") or "").lower().startswith(("http://", "https://"))])
    return [
        ("Total extracted targets", len(targets)),
        ("Total root domains", len(discovery_roots(targets))),
        ("Hostnames", hostnames),
        ("URLs", urls),
        ("IPv4 addresses", len([t for t in targets if t.get("host_type") == "ipv4"])),
        ("IPv6 addresses", len([t for t in targets if t.get("host_type") == "ipv6"])),
        ("Investigated hosts", len([l for l in links if l.get("kind") == "HOST_SCAN"])),
        ("Discovery operations", len([l for l in links if l.get("kind") == "DISCOVERY"])),
        ("Extracted characters", len(text)),
    ]


def image_target_table(scan):
    """Meaningful extracted-target columns shared by CSV and Excel."""
    scan = scan or {}
    rows = []
    for item in scan.get("targets") or []:
        try:
            confidence = "%d%%" % round(float(item.get("confidence") or 0) * 100)
        except (TypeError, ValueError):
            confidence = "-"
        rows.append((
            item.get("target_number") or "",
            item.get("normalized") or "",
            item.get("original") or "-",
            item.get("host_type") or "-",
            item.get("root_domain") or "-",
            item.get("path") or "-",
            confidence,
            item.get("validation") or "-",
            item.get("classification") or "-",
            "YES" if item.get("selected") else "NO",
        ))
    return (
        ["No.", "Host", "Original", "Type", "Root Domain", "Path",
         "Confidence", "Validation", "Classification", "Selected"],
        rows,
    )


def image_root_groups(scan):
    from image_scanner.targets import discovery_roots, group_targets_by_root

    scan = scan or {}
    targets = scan.get("targets") or []
    grouped = group_targets_by_root(targets)
    public = set(discovery_roots(targets))
    rows = []
    for root, hosts in grouped.items():
        if root not in public:
            continue
        rows.append((root, ", ".join(str(host.get("normalized")) for host in hosts)))
    return rows


def image_link_rows(scan, kind):
    scan = scan or {}
    rows = []
    for link in scan.get("links") or []:
        if link.get("kind") != kind:
            continue
        rows.append((
            link.get("target") or "-",
            link.get("reference") or "-",
            link.get("status") or "-",
        ))
    return rows


def image_problem_rows(scan):
    scan = scan or {}
    rows = []
    for link in scan.get("links") or []:
        if str(link.get("status") or "").upper() in (
            "FAILED", "PARTIAL", "CANCELLED", "INTERRUPTED",
        ):
            rows.append((
                link.get("kind") or "-",
                link.get("target") or "-",
                link.get("reference") or "-",
                link.get("status") or "-",
            ))
    return rows


def image_final_rows(scan):
    scan = scan or {}
    targets = scan.get("targets") or []
    links = scan.get("links") or []
    return [
        ("Overall result", scan.get("status") or "-"),
        ("Extracted targets", len(targets)),
        ("Completed host investigations", len([
            l for l in links
            if l.get("kind") == "HOST_SCAN" and l.get("status") == "COMPLETED"
        ])),
        ("Outstanding investigations", len([
            l for l in links
            if str(l.get("status") or "").upper() in (
                "RUNNING", "PENDING", "PARTIAL", "INTERRUPTED",
            )
        ])),
        ("Recommended next action",
         "Open a linked investigation report for its evidence, or run Host Scanner on selected targets."),
    ]


def image_report_sections(scan):
    """Ordered report tables shared by PDF, CSV and Excel for Image Scanner."""
    scan = scan or {}
    target_headers, target_rows = image_target_table(scan)
    ocr_text = (scan.get("extracted_text") or "")[:6000]
    sections = [
        ("REPORT INFORMATION", ["Field", "Value"], []),
        ("GENERAL INFORMATION", ["Field", "Value"], image_general_rows(scan)),
        ("SCAN STATISTICS", ["Field", "Value"], image_statistics_rows(scan)),
        ("EXTRACTED TARGETS", target_headers, target_rows),
        ("ROOT-DOMAIN CLASSIFICATION", ["Root Domain", "Hosts"], image_root_groups(scan)),
        ("HOST INVESTIGATION", ["Target", "Reference", "Status"],
         image_link_rows(scan, "HOST_SCAN")),
        ("SUBDOMAIN DISCOVERY", ["Target", "Reference", "Status"],
         image_link_rows(scan, "DISCOVERY")),
        ("PROVIDER INTELLIGENCE", ["Field", "Value"], [
            ("Note", "Provider relationships are reported inside each linked "
                     "investigation; unverified candidates are not provider findings."),
        ]),
        ("FAILED & PARTIAL INVESTIGATIONS",
         ["Investigation", "Target", "Reference", "Status"], image_problem_rows(scan)),
        ("FINAL SUMMARY", ["Field", "Value"], image_final_rows(scan)),
        ("EXTRACTED OCR TEXT", ["Field", "Value"],
         [("OCR text", ocr_text or "-")]),
    ]
    return sections


def image_report_model(scan, owner=None, generated_at=None):
    scan = scan or {}
    generated = generated_at or _now()
    reference = scan.get("image_scan_id") or "-"
    sections = image_report_sections(scan)
    branding = branding_information_rows(
        owner=owner, scan_type="Image Scanner", reference=reference,
        generated_at=generated,
    )
    sections[0] = ("REPORT INFORMATION", ["Field", "Value"], branding)
    return {
        "report_type": "Image Scanner Report",
        "title": "DEIZZEN HOSTINTEL IMAGE INTELLIGENCE REPORT",
        "target": scan.get("filename") or "image",
        "reference": reference,
        "scan_type": "Image Scanner",
        "generated_at": generated,
        "information": report_information_rows(
            owner=owner, scan_type="Image Scanner", reference=reference,
            generated_at=generated,
        ),
        "branding": branding,
        "sections": sections,
    }


def clean_headers(headers):
    """Report table headings without interface emoji."""
    from reports.branding import export_text
    return [export_text(header) for header in headers or []]
