"""Structured CSV exports with safe encoding and escaping.

A CSV file starts with a ``Section`` column so report information, findings,
warnings and final classification follow the same order as the PDF.  The
report information block is clearly labelled in that column rather than
mixed into data records.  Branding and export metadata also live on the
Metadata worksheet of an XLSX workbook and in the PDF document information.

The table builders are shared with the Excel writer, so CSV and Excel keep the
same columns and values.  Files use UTF-8 with BOM and CRLF line endings so
older Microsoft Excel and LibreOffice open them cleanly.
"""
import csv
import io
import json
from datetime import datetime, timezone
from http import HTTPStatus

from reports.branding import (
    branding_rows, export_text, neutralize_formula,
)  # re-exported for compatibility


def _now():
    return datetime.now(timezone.utc).isoformat()


def _cell(value):
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple, set)):
        try:
            return export_text(json.dumps(value, ensure_ascii=False, default=str))
        except Exception:
            return export_text(value)
    if isinstance(value, bool):
        return "YES" if value else "NO"
    return neutralize_formula(export_text(value))


def _writer():
    out = io.StringIO(newline="")
    return out, csv.writer(out, lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)


def _friendly_time(value):
    """Readable portable date and time for table cells."""
    text = str(value or "").strip()
    if not text or text == "-":
        return ""
    raw = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(raw)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
    except (TypeError, ValueError):
        return text


def _status_text(code):
    if code is None:
        return ""
    try:
        number = int(code)
    except (TypeError, ValueError):
        return str(code)
    try:
        return f"{number} {HTTPStatus(number).phrase}"
    except ValueError:
        return str(number)


def _present(value):
    if value is None:
        return False
    if isinstance(value, (list, tuple, set, dict)):
        return bool(value)
    return str(value).strip().lower() not in ("", "none", "null", "n/a", "na", "unknown")


def _text(value, separator=", "):
    if isinstance(value, (list, tuple, set)):
        values = [str(item).strip() for item in value if _present(item)]
        return separator.join(values)
    if isinstance(value, dict):
        values = [f"{key}: {val}" for key, val in value.items() if _present(val)]
        return separator.join(values)
    return str(value).strip() if _present(value) else ""


def _first(*values):
    for value in values:
        text = _text(value)
        if text:
            return text
    return ""


def _status_mark(value):
    """Plain status value for downloadable files; no emoji."""
    word = str(value or "").strip().upper()
    return word or "UNKNOWN"


def branded_csv(sections, owner=None, report_type=None, generated_at=None,
                report_meta=None, column_order=None):
    """Build one clean CSV table with the real column headers on row 1.

    Multiple sections with identical headers are joined into the same table.
    Sections with different headers are merged into one consistent table with
    a leading ``📂 Section`` column so all records stay in one dataset.
    ``owner``, ``report_type``, ``generated_at`` and ``report_meta`` are kept
    for caller compatibility; they belong in XLSX Metadata or TXT/PDF bodies.
    """
    prepared = []
    for title, headers, rows in sections or []:
        hdrs = [export_text(header) for header in (headers or [])]
        clean_rows = [[_cell(value) for value in row] for row in (rows or [])]
        prepared.append((export_text(title), hdrs, clean_rows))
    out, writer = _writer()
    if not prepared:
        writer.writerow(["Message"])
        writer.writerow(["No recorded data."])
        return ("\ufeff" + out.getvalue()).encode("utf-8")
    if len(prepared) == 1:
        headers = prepared[0][1]
        rows = prepared[0][2]
    else:
        # Multiple sections stay in one consistent table and keep their
        # section name, even when they share the same field/value headers.
        headers = ["Section"]
        ordered_headers = list(column_order or [])
        for _title, hdrs, _rows in prepared:
            for header in hdrs:
                if header not in ordered_headers:
                    ordered_headers.append(header)
        for header in ordered_headers:
            if header not in headers:
                headers.append(header)
        rows = []
        for title, hdrs, section_rows in prepared:
            for row in section_rows:
                mapped = {
                    header: row[index] if index < len(row) else ""
                    for index, header in enumerate(hdrs)
                }
                rows.append(
                    [title] + [mapped.get(header, "") for header in headers[1:]]
                )
    writer.writerow([_cell(header) for header in headers])
    for row in rows:
        values = list(row)[:len(headers)]
        values.extend([""] * (len(headers) - len(values)))
        writer.writerow([_cell(value) for value in values])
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


# --- Horizontal host registry -------------------------------------------------

HOST_REGISTRY_BASE_HEADERS = [
    "No.",
    "Host",
    "IP",
    "HTTP",
    "Server",
    "System",
    "CDN",
    "Subdomains",
    "Date",
]

# Detailed host fields belong on the Host Details worksheet, not in the main
# registry.  They remain available for exports and reports.
HOST_REGISTRY_EXTRA_HEADERS = [
    "HTTPS",
    "TLS",
    "Hosting",
    "ASN",
    "Redirect",
    "Response Time",
    "Open Ports",
    "Security",
    "Classification",
    "Result",
    "Final URL",
    "Page Title",
    "Canonical URL",
    "Country",
    "DNS",
    "DNS TTL",
    "DNSSEC",
    "Cookies",
    "SNI",
    "WebSocket",
    "Headers",
    "Technologies",
    "Coverage",
    "Diagnostics",
]

# The main registry is intentionally compact: columns A-I only.
HOST_REGISTRY_HEADERS = list(HOST_REGISTRY_BASE_HEADERS)


def _scan_addresses(scan, dns):
    values = []
    for rtype in ("A", "AAAA"):
        values.extend((dns.get(rtype) or {}).get("values") or [])
    if not values and _present(scan.get("ip")):
        values.append(scan.get("ip"))
    seen = []
    for value in values:
        text = str(value).strip()
        if text and text not in seen:
            seen.append(text)
    return seen


def _scan_subdomains(scan, host):
    names = []
    block = scan.get("subdomains")
    if isinstance(block, dict):
        for item in block.get("candidates") or []:
            name = item.get("host") if isinstance(item, dict) else item
            if _present(name) and str(name).lower() != str(host or "").lower():
                names.append(str(name))
        for item in block.get("subdomains") or []:
            name = item.get("host") if isinstance(item, dict) else item
            if _present(name) and str(name).lower() != str(host or "").lower():
                names.append(str(name))
    intel = scan.get("response_intel")
    if isinstance(intel, dict):
        for key in ("hosts", "related_hosts", "subdomain_hosts"):
            for item in intel.get(key) or []:
                name = item.get("host") if isinstance(item, dict) else item
                if _present(name) and str(name).lower() != str(host or "").lower():
                    names.append(str(name))
    unique = list(dict.fromkeys(names))
    if unique:
        return ", ".join(unique)
    if isinstance(block, dict) or isinstance(intel, dict):
        return "None"
    return "Not Tested"


def _scan_dns_records(dns):
    if not isinstance(dns, dict) or not dns:
        return "Not Tested", "Not Recorded"
    parts = []
    ttl = None
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "PTR"):
        record = dns.get(rtype)
        if not isinstance(record, dict):
            continue
        values = record.get("values") or []
        if not values:
            continue
        texts = []
        for value in values:
            if isinstance(value, dict):
                inner = value.get("values") or []
                if inner:
                    texts.append(", ".join(str(item) for item in inner))
                elif value.get("ip"):
                    texts.append(str(value.get("ip")))
            else:
                texts.append(str(value))
        if texts:
            parts.append(f"{rtype}: {', '.join(texts)}")
        if ttl is None and record.get("ttl") is not None:
            ttl = record.get("ttl")
    if ttl is None and dns.get("ttl") is not None:
        ttl = dns.get("ttl")
    records = " | ".join(parts) if parts else "None"
    ttl_text = f"{ttl}s" if ttl is not None else "Not Recorded"
    return records, ttl_text


def _redirect_info(scan, http):
    intel = http.get("redirect")
    if isinstance(intel, dict) and intel:
        if intel.get("redirected"):
            return _first(intel.get("destination"), intel.get("final_url"),
                          http.get("final_url")) or "Redirected"
        completion = str(intel.get("completion") or "").upper()
        if completion in ("FAILED", "LOOP", "LIMIT REACHED", "NO DESTINATION"):
            return f"FAILED · {_first(intel.get('error'), completion)}"
        return "None"
    redirects = http.get("redirects")
    if isinstance(redirects, dict):
        for scheme in ("https", "http"):
            data = redirects.get(scheme) or {}
            if data.get("redirected"):
                hops = data.get("hops") or []
                target = hops[-1].get("location") if hops and isinstance(hops[-1], dict) else None
                return _first(target, data.get("final_url"),
                              http.get("final_url")) or "Redirected"
    if http:
        return "None"
    return "Not Tested"


def _port_text(scan):
    ports = scan.get("ports")
    if isinstance(ports, list):
        opened = [
            str(item.get("port")) for item in ports
            if isinstance(item, dict) and str(item.get("status") or "").upper() == "OPEN"
        ]
        return ", ".join(opened) if opened else "None"
    if isinstance(ports, dict):
        return "Not Tested" if ports.get("error") else "None"
    return "Not Tested"


def _security_text(scan, http):
    bits = []
    try:
        from bot.ui.host_report import security_findings
        findings = security_findings(scan) or {}
        for key in ("confirmed", "potential", "failed", "inconclusive"):
            for value in (findings.get(key) or [])[:2]:
                text = _text(value)
                if text and text not in bits:
                    bits.append(text)
    except Exception:
        pass
    try:
        from bot.ui.host_report import _header_set
        present, missing = _header_set(scan)
        if present:
            bits.append("Set: " + ", ".join(sorted(present)))
        if missing:
            bits.append("Missing: " + ", ".join(sorted(missing)))
    except Exception:
        pass
    if bits:
        text = "; ".join(bits)
        return text[:600] + ("..." if len(text) > 600 else "")
    return "Not Recorded" if http else "Not Tested"


def _tls_text(scan):
    try:
        from bot.ui.host_report import CERT_MARKS, CERT_UNAVAILABLE, certificate_state
        state = certificate_state(scan)
        if state.get("state") == CERT_UNAVAILABLE:
            return "Not Tested"
        mark = CERT_MARKS.get(state.get("state"), "❔")
        return f"{mark} {state.get('state')}"
    except Exception:
        value = _first(scan.get("certificate_status"), scan.get("tls_verification"))
        return value or "Not Tested"


def _classification_text(scan):
    try:
        from bot.handlers.scan_nav import host_state_line
        return host_state_line(scan)
    except Exception:
        return _first(scan.get("classification"), scan.get("status")) or "UNKNOWN"


def _result_text(scan):
    status = _first(scan.get("status")) or "UNKNOWN"
    return _status_mark(status)


def host_registry_row(scan, number=1, job_id=None, scan_type=None):
    """One complete horizontal host record for Excel and CSV."""
    scan = scan if isinstance(scan, dict) else {}
    dns = scan.get("dns") if isinstance(scan.get("dns"), dict) else {}
    http = scan.get("http") if isinstance(scan.get("http"), dict) else {}
    ipi = scan.get("ip_intel") if isinstance(scan.get("ip_intel"), dict) else {}
    st = scan.get("server_tech") if isinstance(scan.get("server_tech"), dict) else {}
    cdn = scan.get("cdn") if isinstance(scan.get("cdn"), dict) else {}
    host = _first(
        scan.get("host"), scan.get("target"), scan.get("hostname"),
        scan.get("domain"), scan.get("endpoint"),
    ) or "-"
    addresses = _scan_addresses(scan, dns)
    http_status = http.get("http_status")
    https_status = http.get("https_status")
    http_tested = bool(
        http.get("tested_url") or http.get("final_url") or http.get("errors")
        or http_status is not None or https_status is not None
    )
    server = _first(
        http.get("server_header"), st.get("server_header"),
        ((http.get("headers") or {}).get("server")
         if isinstance(http.get("headers"), dict) else None),
    )
    if not server and isinstance(scan.get("http"), dict):
        headers = http.get("headers") if isinstance(http.get("headers"), dict) else {}
        server = _first(headers.get("server"), headers.get("Server"))
    provider = _first(cdn.get("provider"), ipi.get("hosting"), ipi.get("provider"))
    cdn_class = str(cdn.get("classification") or "").strip()
    if provider:
        cdn_text = provider
    elif cdn_class:
        cdn_text = "Not Tested" if "NOT TESTED" in cdn_class.upper() else (
            "Not Detected" if cdn_class.upper() in ("NOT DETECTED", "UNKNOWN", "NONE")
            else cdn_class
        )
    elif http_tested:
        cdn_text = "Not Detected"
    else:
        cdn_text = "Not Tested"
    os_text = _first(scan.get("os_indicator"), scan.get("os"), ipi.get("os"))
    if not os_text:
        os_text = "Not Detected"
    hosting = _first(ipi.get("hosting"), ipi.get("isp"), ipi.get("org"),
                     ipi.get("provider"))
    if not hosting:
        hosting = "Not Resolved" if not addresses and not http_tested else "Not Detected"
    asn = ipi.get("asn")
    if isinstance(asn, dict):
        asn = _first(asn.get("asn"), asn.get("number"), asn.get("name"))
    dns_records, dns_ttl = _scan_dns_records(dns)
    timings = http.get("timings") if isinstance(http.get("timings"), dict) else {}
    response = _first(http.get("response_time_ms"), timings.get("total_ms"))
    if response and not str(response).endswith("ms"):
        response = f"{response} ms"
    headers = http.get("headers") if isinstance(http.get("headers"), dict) else {}
    header_text = "; ".join(f"{key}: {value}" for key, value in headers.items())
    if len(header_text) > 800:
        header_text = header_text[:800] + "..."
    cookies = http.get("cookies")
    if isinstance(cookies, list):
        cookie_text = ", ".join(
            str(item.get("name") or "cookie") if isinstance(item, dict) else str(item)
            for item in cookies if _present(item)
        ) or "None"
    else:
        cookie_text = _first(cookies) or ("None" if http_tested else "Not Tested")
    sni = _first(scan.get("sni"))
    websocket = (
        scan.get("websocket_basic") or scan.get("websocket")
        or http.get("websocket")
    )
    if isinstance(websocket, dict):
        websocket = _first(
            websocket.get("status"), websocket.get("upgrade"),
            "HTTP 101" if websocket.get("status_code") == 101 else None,
        ) or "Observed"
    websocket_text = _first(websocket) or ("Not Tested" if not http_tested else "Not Detected")
    dnssec = scan.get("dnssec") or dns.get("dnssec") or {}
    dnssec_text = _text(dnssec.get("status")) if isinstance(dnssec, dict) else _text(dnssec)
    if not dnssec_text:
        dnssec_text = "Not Tested"
    technologies = _text(st.get("technologies"))
    if not technologies:
        technologies = "Not Detected"
    coverage = scan.get("coverage")
    coverage_text = _text(coverage, " · ") if isinstance(coverage, dict) else _text(coverage)
    if not coverage_text:
        coverage_text = "Not Recorded"
    errors = []
    for source in (scan.get("errors"), http.get("errors")):
        if isinstance(source, list):
            errors.extend(str(item) for item in source if _present(item))
    diagnostics = "; ".join(dict.fromkeys(errors))
    if len(diagnostics) > 600:
        diagnostics = diagnostics[:600] + "..."
    if not diagnostics:
        diagnostics = "None"
    scan_date = _first(
        scan.get("timestamp"), scan.get("started_at"), scan.get("created_at"),
        scan.get("finished_at"), scan.get("completed_at"),
    )
    redirect_dest = _redirect_info(scan, http)
    tls = _tls_text(scan)
    classification = _classification_text(scan)
    base_row = [
        f"{int(number):03d}" if str(number).isdigit() else str(number),
        host,
        ", ".join(addresses) if addresses else "Not Resolved",
        _status_text(http_status) if http_status is not None else (
            "Not Tested" if not http_tested else "No Response"
        ),
        server or "Not Detected",
        os_text,
        cdn_text,
        _scan_subdomains(scan, host),
        _friendly_time(scan_date) or "Not Recorded",
    ]
    # Keep the compact registry in the returned row.  Detailed values stay
    # available through host_detail_rows() for the Host Details worksheet.
    host_registry_row.last_detail = [
        ("🔐 HTTPS", _status_text(https_status) if https_status is not None else (
            "Not Tested" if not http_tested else "No Response"
        )),
        ("🌐 IPv4", ", ".join(value for value in addresses if ":" not in value) or "None"),
        ("🌐 IPv6", ", ".join(value for value in addresses if ":" in value) or "None"),
        ("🔒 TLS", tls),
        ("🏢 Hosting", hosting),
        ("🧩 ASN", _text(asn) or "Not Detected"),
        ("↪️ Redirect", redirect_dest),
        ("⚡ Response Time", response or "Not Recorded"),
        ("🔌 Open Ports", _port_text(scan)),
        ("🛡️ Security", _security_text(scan, http)),
        ("📊 Classification", classification),
        ("📝 Result", _result_text(scan)),
        ("🗺️ Final URL", _first(http.get("final_url")) or "Not Tested"),
        ("📄 Page Title", _first(http.get("page_title")) or "Not Detected"),
        ("🔗 Canonical URL", _first(http.get("canonical")) or "Not Detected"),
        ("🌍 Country", _first(ipi.get("country")) or "Not Detected"),
        ("🏷️ DNS", dns_records),
        ("⏱️ DNS TTL", dns_ttl),
        ("🧪 DNSSEC", dnssec_text),
        ("🍪 Cookies", cookie_text),
        ("📡 SNI", sni or "Not Detected"),
        ("🔌 WebSocket", websocket_text),
        ("🧾 Headers", header_text or "Not Recorded"),
        ("⚙️ Technologies", technologies),
        ("📊 Coverage", coverage_text),
        ("⚠️ Diagnostics", diagnostics),
    ]
    return base_row


def host_detail_rows(scan, job_id=None, scan_type=None):
    """Detailed field/value rows for the supplementary Excel worksheet."""
    host_registry_row(scan, 1, job_id=job_id, scan_type=scan_type)
    return list(getattr(host_registry_row, "last_detail", []) or [])


def host_registry_table(scan, job_id=None, scan_type=None):
    """Return ``(headers, rows)`` for a horizontal host registry."""
    return list(HOST_REGISTRY_HEADERS), [
        host_registry_row(scan, 1, job_id=job_id, scan_type=scan_type),
    ]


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
    if str(scan_type or "").upper() == "HOST_SCAN":
        headers, rows = host_registry_table(scan, job_id=job_id, scan_type=scan_type)
        sections = [        ("HOST REGISTRY", headers, rows)]
    else:
        rows = [
            ("Scan result", field, value)
            for field, value in _flatten_mapping(scan)
        ]
        sections = [("SCAN DATA", ["Section", "Field", "Value"], rows)]
    return sections, meta, report_type


def host_scan_csv(scan, job_id=None, owner=None, scan_type="HOST_SCAN",
                  generated_at=None):
    """Approved host scan CSV: one host row, one fact per column."""
    from reports.approved_export import host_scan_csv as approved_csv
    return approved_csv(scan, job_id=job_id)
    from reports.report_model import host_report_model

    generated = generated_at or _now()
    report_type = {
        "HOST_SCAN": "Host Scanner Report",
        "SNI_SCAN": "TLS & SNI Report",
        "WS_TEST": "WebSocket Report",
        "PORT_SCAN": "Port & Service Report",
    }.get(str(scan_type or "").upper(), "Scan Report")
    if str(scan_type or "").upper() != "HOST_SCAN":
        sections, _meta, _report_type = host_scan_tables(scan, job_id, scan_type)
        return branded_csv(
            sections, owner=owner, report_type=report_type,
            generated_at=generated,
        )
    from reports.host_table import HOST_TABLE_COLUMNS, build_host_table
    columns, rows = build_host_table(
        scan, job_id=job_id, scan_type="HOST_SCAN", generated_at=generated,
    )
    if rows:
        return branded_csv(
            [("Hosts", columns, rows)], owner=owner, report_type=report_type,
            generated_at=generated,
        )
    model = host_report_model(
        scan, job_id=job_id, owner=owner, scan_type="Host Scanner",
        generated_at=generated,
    )
    sections = [
        ("REPORT INFORMATION", ["Field", "Value"], model["branding"]),
        ("EXECUTIVE SUMMARY", ["Field", "Value"],
         model["executive_summary"] + model["stats"]),
        ("HOST REGISTRY", model["registry"][0], model["registry"][1]),
    ]
    for section in model["sections"]:
        sections.append((section["title"], ["Field", "Value"], section["rows"]))
    if model["warnings"]:
        sections.append((
            "WARNINGS", ["Field", "Value"],
            [("Warning %d" % (index + 1), error) for index, error in enumerate(model["warnings"])],
        ))
    sections.append((
        "FINAL CLASSIFICATION & CONCLUSION", ["Field", "Value"],
        model["final_classification"],
    ))
    return branded_csv(
        sections, owner=owner, report_type=report_type,
        generated_at=generated,
        column_order=list(HOST_REGISTRY_HEADERS) + ["Field", "Value"],
    )


def generic_scan_csv(scan, job_id=None, owner=None, scan_type="SCAN",
                     generated_at=None):
    return host_scan_csv(
        scan, job_id=job_id, owner=owner, scan_type=scan_type,
        generated_at=generated_at,
    )


DISCOVERY_HEADERS = list(HOST_REGISTRY_BASE_HEADERS) + [
    "Status",
    "Reason",
]


def _discovery_headers_count():
    return len(DISCOVERY_HEADERS)


def discovery_record(item, payload, number, category=None, status=None, reason=None):
    """One canonical discovery row used by CSV and Excel output."""
    payload = payload or {}
    result = payload.get("discovery") or {}
    item = item if isinstance(item, dict) else {}
    try:
        from bot.ui import discovery_view
    except Exception:  # pragma: no cover - import fallback
        discovery_view = None
    attempts = [a for a in (((item.get("http") or {}).get("attempts") or []))
                if isinstance(a, dict)]

    def scheme_attempt(scheme):
        rows = [a for a in attempts if str(a.get("scheme") or "").lower() == scheme]
        return rows[-1] if rows else None

    def scheme_status(scheme):
        attempt = scheme_attempt(scheme)
        if not attempt:
            evidence = (item.get("http") or {})
            value = evidence.get(f"{scheme}_status")
            if value is not None:
                return _status_text(value)
            return "Not Tested"
        if attempt.get("status") is not None:
            return _status_text(attempt.get("status"))
        if attempt.get("error"):
            return "No Response"
        return "Not Tested"

    final = next((a for a in reversed(attempts) if a.get("final_url")), {})
    last_attempt = attempts[-1] if attempts else {}
    redirect_bits = []
    for attempt in attempts:
        for hop in attempt.get("redirects") or []:
            if isinstance(hop, dict):
                redirect_bits.append(
                    "%s -> %s" % (hop.get("status") or "?", hop.get("location") or "")
                )
    redirect_info = " | ".join(redirect_bits) or (
        "No redirect" if attempts else "Not Tested"
    )
    redirect_destination = ""
    if redirect_bits:
        hop = None
        for attempt in reversed(attempts):
            hops = [h for h in (attempt.get("redirects") or []) if isinstance(h, dict)]
            if hops:
                hop = hops[-1]
                break
        redirect_destination = _first(hop.get("location") if hop else None)
    redirect_destination = redirect_destination or (
        _first(final.get("final_url")) if redirect_bits else ""
    )
    if not redirect_destination:
        redirect_destination = "None" if attempts else "Not Tested"
    addresses = [str(value) for value in (item.get("addresses") or [])]
    sources = item.get("sources") or [item.get("source") or ""]
    dns_info = item.get("dns") if item.get("dns") else (
        ", ".join(addresses) if addresses else "Not Tested"
    )
    category_of = category
    if category_of is None and discovery_view is not None:
        category_of = discovery_view.candidate_category(item)
    if category_of is None:
        category_of = str(item.get("status") or "UNKNOWN").lower()
    status_text = status or item.get("status") or "UNKNOWN"
    reason_text = reason if reason is not None else (
        discovery_view.candidate_reason(item) if discovery_view is not None and hasattr(discovery_view, "candidate_reason")
        else (
            item.get("error")
            or ((item.get("priority_evidence") or {}).get("reason"))
            or ("Verified by real HTTP/HTTPS response" if str(status_text).upper() == "LIVE" else "Not verified")
        )
    )
    tls_parts = [
        str(part) for part in (
            item.get("cert_subject"), item.get("cert_issuer"),
            item.get("cert_expiry"), item.get("sni"),
        ) if _present(part)
    ]
    tls_text = item.get("tls_status") or (", ".join(tls_parts) if tls_parts else "Not Tested")
    hosting = _first(
        item.get("hosting"), item.get("hosting_provider"), item.get("provider"),
    ) or "Not Detected"
    server = _first(
        item.get("server_tech"), item.get("server"),
        (item.get("http") or {}).get("server"),
    ) or "Not Detected"
    response_ms = _first(item.get("response_time_ms"), last_attempt.get("elapsed_ms"),
                         last_attempt.get("response_time_ms"))
    if response_ms and not str(response_ms).endswith("ms"):
        response_ms = f"{response_ms} ms"
    headers = _first(item.get("headers"), last_attempt.get("headers"))
    if not headers:
        headers = "Not Recorded"
    open_ports = item.get("open_ports") or item.get("ports")
    if isinstance(open_ports, list):
        ports_text = ", ".join(
            str(port.get("port") if isinstance(port, dict) else port)
            for port in open_ports if _present(port)
        ) or "None"
    else:
        ports_text = _first(open_ports) or "Not Tested"
    security = _first(item.get("security"), item.get("security_headers")) or "Not Recorded"
    if isinstance(item.get("security_headers"), dict):
        headers_block = item["security_headers"]
        security = _first(
            ", ".join(str(x) for x in headers_block.get("present") or []) or None,
            ("Missing: " + ", ".join(str(x) for x in headers_block.get("missing") or []))
            if headers_block.get("missing") else None,
        ) or "Not Recorded"
    final_url = _first(final.get("final_url"), last_attempt.get("final_url"), item.get("final_url"))
    page_title = _first(
        last_attempt.get("title"), final.get("title"), item.get("title"),
    )
    canonical = _first(
        last_attempt.get("canonical"), final.get("canonical"), item.get("canonical"),
    )
    discovered_at = _friendly_time(
        _first(item.get("discovered_at"), result.get("observed_at"),
               payload.get("timestamp"), payload.get("finished_at"))
    )
    verified_at = _friendly_time(
        _first(item.get("observed_at"), item.get("verified_at"),
               result.get("finished_at"), payload.get("finished_at"))
    )
    scan_at = _friendly_time(_first(
        result.get("observed_at"), payload.get("timestamp"), payload.get("finished_at"),
    ))
    tls = ", ".join(tls_parts) or "Not Tested"
    row = [
        f"{int(number):03d}" if str(number).isdigit() else str(number),
        item.get("host") or "-",
        ", ".join(addresses) if addresses else "Not Resolved",
        scheme_status("http"),
        server,
        _first(item.get("os"), item.get("os_indicator")) or "Not Detected",
        _first(item.get("cdn"), item.get("cdn_provider"), item.get("proxy")) or "Not Detected",
        _first(item.get("subdomains"), item.get("discovered_subdomains")) or "None",
        discovered_at or scan_at or "Not Recorded",
        _status_mark(status_text),
        reason_text,
    ]
    if len(row) < _discovery_headers_count():
        row.extend([""] * (_discovery_headers_count() - len(row)))
    return tuple(row[:_discovery_headers_count()])


def discovery_category_items(payload, category):
    """Rows for one category from the same classifier as the Telegram views."""
    payload = payload or {}
    result = payload.get("discovery") or {}
    try:
        from bot.ui import discovery_view
    except Exception:  # pragma: no cover
        discovery_view = None
    rows = []
    numbered = []
    if discovery_view is not None and hasattr(discovery_view, "numbered_candidates"):
        numbered = [item for _number, item in discovery_view.numbered_candidates(payload)]
    candidates = numbered or [item for item in (result.get("candidates") or []) if isinstance(item, dict)]
    for item in candidates:
        if discovery_view is not None:
            actual = discovery_view.candidate_category(item)
            if category == discovery_view.VERIFIED:
                match = str(item.get("status") or "").upper() == "LIVE" and not item.get("captive")
            elif category == discovery_view.PRIORITY:
                match = discovery_view.is_priority(item)
            elif category == discovery_view.UNVERIFIED:
                match = actual in (discovery_view.LIMITED, discovery_view.INCONCLUSIVE)
            else:
                match = actual == category
            if not match:
                continue
        rows.append(discovery_record(item, payload, len(rows) + 1))
    if category == "rejected":
        for item in result.get("rejected") or []:
            if isinstance(item, dict):
                rows.append(discovery_record(
                    {"host": item.get("host"), "status": "REJECTED",
                     "sources": [item.get("source") or "certificate transparency"],
                     "kind": "rejected"},
                    payload, len(rows) + 1, category="rejected",
                    status="REJECTED", reason=item.get("reason") or "",
                ))
    return rows


def discovery_table(payload):
    """Return ``(headers, rows, meta)`` for the one discovery dataset."""
    payload = payload or {}
    result = payload.get("discovery") or {}
    rows = []
    seen_hosts = set()
    for category in ("verified", "priority", "unverified", "rejected"):
        for row in discovery_category_items(payload, category):
            host = str(row[1] if len(row) > 1 else "").strip().lower()
            if host and host in seen_hosts:
                continue
            if host:
                seen_hosts.add(host)
            rows.append(row)
    renumbered = []
    for index, row in enumerate(rows, start=1):
        values = list(row)
        values[0] = f"{index:03d}"
        renumbered.append(tuple(values))
    meta = [
        ("Original target", result.get("domain") or payload.get("domain") or "-"),
        ("Scan ID", payload.get("job_id") or "-"),
        ("Status", payload.get("status") or "-"),
        ("Observed at", payload.get("timestamp") or result.get("observed_at") or "-"),
        ("Total discovered", len(result.get("candidates") or [])),
    ]
    return list(DISCOVERY_HEADERS), renumbered, meta


def discovery_csv(payload, owner=None, generated_at=None):
    """Discovery dataset with report information, summary and attribution."""
    from reports.report_model import branding_information_rows

    payload = payload or {}
    result = payload.get("discovery") or {}
    headers, rows, meta = discovery_table(payload)
    generated = generated_at or _now()
    reference = payload.get("job_id") or "-"
    info = branding_information_rows(
        owner=owner, scan_type="Subdomain Discovery Report",
        reference=reference, generated_at=generated,
    )
    try:
        from reports.inventory_counts import discovery_counts
        counts = discovery_counts(payload)
    except Exception:
        counts = {
            "discovered": 0, "verified": 0, "priority": 0,
            "unverified": 0, "rejected": 0,
        }
    summary = [
        ("Original target", result.get("domain") or payload.get("domain") or "-"),
        ("Scan reference", reference),
        ("Scan status", payload.get("status") or "-"),
        ("Observed at", payload.get("timestamp") or result.get("observed_at") or "-"),
        ("Total discovered hosts", counts["discovered"]),
        ("Verified hosts", counts["verified"]),
        ("Priority hosts", counts["priority"]),
        ("Unverified hosts", counts["unverified"]),
        ("Rejected hosts", counts["rejected"]),
    ]
    return branded_csv(
        [
            ("REPORT INFORMATION", ["Field", "Value"], info),
            ("EXECUTIVE SUMMARY", ["Field", "Value"], summary),
            ("SUBDOMAIN DISCOVERY DATASET", headers, rows),
        ],
        owner=owner, report_type="Subdomain Discovery Report",
        generated_at=generated, report_meta=meta,
        column_order=list(DISCOVERY_HEADERS) + ["Field", "Value"],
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
        [("CANDIDATE EVIDENCE", ["Field", "Value"], rows)],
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
        "Host", "Inspection State", "Job ID", "Scan Status",
        "HTTP Status", "HTTPS Status", "Final URL", "Server",
        "IP Addresses",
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
        [("HOST INSPECTIONS", headers, rows)],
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
            _status_mark(link.get("status") or "UNKNOWN"),
            _friendly_time(link.get("created_at")),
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
            "🔢 Target Number", "🌐 Normalized Host", "🔤 Original",
            "🏷️ Host Type", "🧩 Root Domain", "🗺️ Path", "📊 Confidence",
            "✅ Validation", "📊 Classification", "☑️ Selected",
            "🔤 OCR Evidence",
        ], target_rows),
        ("🔗 LINKED INVESTIGATIONS", [
            "🗂️ Kind", "🆔 Reference", "🎯 Target", "📋 Status", "🕒 Created At",
        ], link_rows),
    ]
    return sections, meta


def image_scan_csv(scan, owner=None, generated_at=None):
    """Image report CSV with the same sections and branding as the PDF."""
    from reports.report_model import image_report_model

    model = image_report_model(
        scan, owner=owner, generated_at=generated_at or _now(),
    )
    return branded_csv(
        list(model["sections"]),
        owner=owner, report_type="Image Scanner Report",
        generated_at=model["generated_at"],
    )
