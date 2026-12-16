"""Structured CSV exports with safe encoding, escaping and shared branding.

CSV has an information block at the top, followed by real tables with column
headers.  The file uses UTF-8 with BOM and CRLF line endings so older Microsoft
Excel and LibreOffice open it cleanly.  Every value is escaped by ``csv``.

The table builders are shared with the Excel writer, so CSV, Excel and
invoice-style structured output keep the same columns and values.
"""
import csv
import io
import json
from datetime import datetime, timezone

from reports.branding import branding_rows


def _now():
    return datetime.now(timezone.utc).isoformat()


def _cell(value):
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple, set)):
        try:
            return json.dumps(value, ensure_ascii=False, default=str)
        except Exception:
            return str(value)
    if isinstance(value, bool):
        return "YES" if value else "NO"
    return str(value)


def _writer():
    out = io.StringIO(newline="")
    return out, csv.writer(out, lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)


def branded_csv(sections, owner=None, report_type=None, generated_at=None,
                report_meta=None):
    """Build a CSV with branding and one or more clearly headed tables.

    ``sections`` is a list of ``(title, headers, rows)`` tuples.  Empty
    sections are kept only when they carry an explicit message.
    """
    out, writer = _writer()
    writer.writerow(["📄 DOCUMENT INFORMATION", ""])
    for key, value in branding_rows(owner, report_type, generated_at):
        writer.writerow(["🏷️ %s" % key, value])
    for key, value in (report_meta or []):
        writer.writerow(["🏷️ %s" % key, value])
    for title, headers, rows in sections:
        writer.writerow([])
        writer.writerow([title])
        writer.writerow([_cell(header) for header in headers])
        for row in rows or []:
            writer.writerow([_cell(value) for value in row])
    return ("\ufeff" + out.getvalue()).encode("utf-8")


def _flatten_mapping(data, prefix=""):
    rows = []
    if isinstance(data, dict):
        for key, value in data.items():
            label = "%s.%s" % (prefix, key) if prefix else str(key)
            if isinstance(value, dict):
                rows.extend(_flatten_mapping(value, label))
            elif isinstance(value, (list, tuple)):
                if value and all(isinstance(item, (dict, list, tuple)) for item in value):
                    for index, item in enumerate(value):
                        rows.extend(_flatten_mapping(
                            item, "%s[%d]" % (label, index),
                        ))
                else:
                    rows.append((label, ", ".join(_cell(item) for item in value)))
            else:
                rows.append((label, _cell(value)))
    elif isinstance(data, (list, tuple)):
        for index, value in enumerate(data):
            label = "%s[%d]" % (prefix, index) if prefix else str(index)
            rows.extend(_flatten_mapping(value, label))
    elif data not in (None, ""):
        rows.append((prefix or "Value", _cell(data)))
    return rows


def host_scan_tables(scan, job_id=None, scan_type="HOST_SCAN"):
    """Return ``(sections, meta, report_type)`` for a scan report."""
    scan = scan or {}
    report_type = {
        "HOST_SCAN": "Host Scanner Report",
        "SNI_SCAN": "TLS & SNI Report",
        "WS_TEST": "WebSocket Report",
        "PORT_SCAN": "Port & Service Report",
    }.get(str(scan_type or "").upper(), "Scan Report")
    target = scan.get("host") or scan.get("target") or scan.get("hostname") or scan.get("endpoint") or "-"
    meta = [
        ("Target", target),
        ("Scan reference", job_id or scan.get("job_id") or "-"),
        ("Scan type", scan_type or "HOST_SCAN"),
        ("Status", scan.get("status") or "-"),
        ("Observed at", scan.get("timestamp") or scan.get("started_at") or "-"),
    ]
    sections = []
    if str(scan_type or "").upper() == "HOST_SCAN":
        try:
            from bot.ui.host_report import section_definitions
            for section in section_definitions(scan, full=True):
                if not section.get("available"):
                    continue
                rows = []
                for kind, label, value in section.get("rows") or []:
                    if value in (None, "", [], {}):
                        continue
                    rows.append((section.get("title") or "Section", kind, label, value))
                if rows:
                    sections.append((
                        "📊 SCAN DATA", ["Section", "Record type", "Field", "Value"], rows,
                    ))
        except Exception:
            sections = []
    if not sections:
        rows = [
            ("Scan result", field, value)
            for field, value in _flatten_mapping(scan)
        ]
        sections.append(("📊 SCAN DATA", ["Section", "Field", "Value"], rows))
    return sections, meta, report_type


def host_scan_csv(scan, job_id=None, owner=None, scan_type="HOST_SCAN",
                  generated_at=None):
    """Host, SNI, WebSocket and port scans as labelled rows per section."""
    sections, meta, report_type = host_scan_tables(scan, job_id, scan_type)
    return branded_csv(
        sections, owner=owner, report_type=report_type,
        generated_at=generated_at or _now(), report_meta=meta,
    )


def generic_scan_csv(scan, job_id=None, owner=None, scan_type="SCAN",
                     generated_at=None):
    return host_scan_csv(
        scan, job_id=job_id, owner=owner, scan_type=scan_type,
        generated_at=generated_at,
    )


def discovery_table(payload):
    """Return ``(headers, rows, meta)`` for the discovery candidate table."""
    payload = payload or {}
    result = payload.get("discovery") or {}
    try:
        from bot.ui import discovery_view
        category_of = discovery_view.candidate_category
    except Exception:
        category_of = lambda item: str(item.get("status") or "UNKNOWN")
    rows = []
    candidates = list(result.get("candidates") or [])
    for index, item in enumerate(candidates, start=1):
        if not isinstance(item, dict):
            continue
        attempts = ((item.get("http") or {}).get("attempts") or [])
        final = next(
            (row for row in reversed(attempts)
             if isinstance(row, dict) and row.get("final_url")),
            {},
        )
        first_ok = next(
            (row for row in attempts
             if isinstance(row, dict) and row.get("status") is not None),
            {},
        )
        rows.append((
            index,
            item.get("host") or "-",
            category_of(item),
            item.get("status") or "UNKNOWN",
            ", ".join(str(value) for value in item.get("addresses") or []),
            ", ".join(str(value) for value in (item.get("sources") or [item.get("source") or ""]) if value),
            item.get("kind") or "-",
            "YES" if item.get("priority") else "NO",
            first_ok.get("status") if first_ok else "",
            first_ok.get("scheme") if first_ok else "",
            final.get("final_url") or "",
            item.get("error") or "",
        ))
    for item in result.get("rejected") or []:
        if not isinstance(item, dict):
            continue
        rows.append((
            len(rows) + 1, item.get("host") or "-", "rejected", "REJECTED",
            "", item.get("source") or "", "rejected", "NO", "", "", "",
            item.get("reason") or "",
        ))
    headers = [
        "Number", "Host", "Category", "Status", "Addresses", "Sources",
        "Kind", "Priority", "HTTP status", "Scheme", "Final URL", "Error",
    ]
    meta = [
        ("Target domain", payload.get("domain") or result.get("domain") or "-"),
        ("Discovery reference", payload.get("job_id") or "-"),
        ("Status", payload.get("status") or "-"),
        ("Observed at", payload.get("timestamp") or result.get("observed_at") or "-"),
        ("Candidates", len(candidates)),
    ]
    return headers, rows, meta


def discovery_csv(payload, owner=None, generated_at=None):
    """Discovery candidate table with one row per candidate and clear columns."""
    payload = payload or {}
    headers, rows, meta = discovery_table(payload)
    return branded_csv(
        [("🔍 DISCOVERY CANDIDATES", headers, rows)],
        owner=owner, report_type="Subdomain Discovery Report",
        generated_at=generated_at or _now(), report_meta=meta,
    )


def discovery_candidate_table(payload, number):
    payload = payload or {}
    result = payload.get("discovery") or {}
    candidates = result.get("candidates") or []
    try:
        item = candidates[int(number) - 1]
    except (IndexError, TypeError, ValueError):
        item = {}
    rows = [(field, value) for field, value in _flatten_mapping(item)]
    meta = [
        ("Discovery reference", payload.get("job_id") or "-"),
        ("Candidate number", number),
        ("Host", item.get("host") if isinstance(item, dict) else "-"),
        ("Target domain", payload.get("domain") or "-"),
    ]
    return rows, meta


def discovery_candidate_csv(payload, number, owner=None, generated_at=None):
    rows, meta = discovery_candidate_table(payload, number)
    return branded_csv(
        [("🔍 CANDIDATE EVIDENCE", ["Field", "Value"], rows)],
        owner=owner, report_type="Subdomain Discovery Candidate Report",
        generated_at=generated_at or _now(), report_meta=meta,
    )


def discovery_inspection_table(payload, batch, scans=None):
    payload = payload or {}
    batch = batch or {}
    scans = scans or {}
    rows = []
    for record in batch.get("results") or []:
        job_id = record.get("job_id")
        scan = scans.get(job_id) or {}
        http = scan.get("http") or {}
        dns = scan.get("dns") or {}
        addresses = []
        for record_type in ("A", "AAAA"):
            addresses.extend((dns.get(record_type) or {}).get("values") or [])
        rows.append((
            record.get("host") or "-",
            record.get("state") or "-",
            job_id or "",
            scan.get("status") or "",
            http.get("http_status") if http.get("http_status") is not None else "",
            http.get("https_status") if http.get("https_status") is not None else "",
            http.get("final_url") or "",
            http.get("server_header") or "",
            ", ".join(str(value) for value in addresses),
        ))
    headers = [
        "Host", "Inspection state", "Job ID", "Scan status", "HTTP status",
        "HTTPS status", "Final URL", "Server", "IP addresses",
    ]
    meta = [
        ("Discovery reference", payload.get("job_id") or "-"),
        ("Domain", payload.get("domain") or "-"),
        ("Batch inspected", batch.get("inspected", 0)),
        ("Batch limit", batch.get("limit", 0)),
        ("Batch cancelled", "YES" if batch.get("cancelled") else "NO"),
    ]
    return headers, rows, meta


def discovery_inspection_csv(payload, batch, scans=None, owner=None,
                             generated_at=None):
    headers, rows, meta = discovery_inspection_table(payload, batch, scans)
    return branded_csv(
        [("🧪 HOST INSPECTIONS", headers, rows)],
        owner=owner, report_type="Discovery Inspection Report",
        generated_at=generated_at or _now(), report_meta=meta,
    )


def image_scan_tables(scan):
    scan = scan or {}
    targets = scan.get("targets") or []
    links = scan.get("links") or []
    target_rows = []
    for item in targets:
        occurrences = item.get("occurrences") or []
        target_rows.append((
            item.get("target_number") or "",
            item.get("normalized") or "",
            item.get("original") or "",
            item.get("host_type") or "",
            item.get("root_domain") or "",
            item.get("path") or "",
            item.get("confidence") if item.get("confidence") is not None else "",
            item.get("validation") or "",
            item.get("classification") or "",
            "YES" if item.get("selected") else "NO",
            " | ".join(
                str(occ.get("line") or "") for occ in occurrences
                if isinstance(occ, dict)
            ),
        ))
    link_rows = [
        (
            link.get("kind") or "",
            link.get("reference") or "",
            link.get("target") or "",
            link.get("status") or "",
            link.get("created_at") or "",
        )
        for link in links
    ]
    meta = [
        ("Image scan reference", scan.get("image_scan_id") or "-"),
        ("Image file", scan.get("filename") or "image"),
        ("Status", scan.get("status") or "-"),
        ("Created at", scan.get("created_at") or "-"),
        ("Finished at", scan.get("finished_at") or "-"),
    ]
    sections = [
        ("🖼️ EXTRACTED TARGETS", [
            "Target number", "Normalized host", "Original", "Host type",
            "Root domain", "Path", "Confidence", "Validation",
            "Classification", "Selected", "OCR evidence",
        ], target_rows),
        ("🔗 LINKED INVESTIGATIONS", [
            "Kind", "Reference", "Target", "Status", "Created at",
        ], link_rows),
    ]
    return sections, meta


def image_scan_csv(scan, owner=None, generated_at=None):
    sections, meta = image_scan_tables(scan)
    return branded_csv(
        sections,
        owner=owner, report_type="Image Scanner Report",
        generated_at=generated_at or _now(), report_meta=meta,
    )
