"""Genuine Excel ``.xlsx`` exports for DEIZZEN HOSTINTEL.

The workbook is written directly in OOXML (zip + XML), so it needs no optional
Excel package.  Operational data uses horizontal tables with a real header row,
frozen headers, filters and readable widths.  Branding and export metadata live
on a dedicated ``🏷️ Metadata`` worksheet; they are never mixed into data rows.
"""
import io
import re
import zipfile
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reports.branding import branding_rows, export_text, neutralize_formula
from reports.inventory_counts import count_inventory_records
from discovery.verification import (
    candidate_is_confirmed_nxdomain,
    is_confirmed_nxdomain,
    is_interrupted_scan_status,
)
from reports.csv_report import (
    DISCOVERY_HEADERS,
    HOST_REGISTRY_HEADERS,
    _first,
    _friendly_time,
    _scan_addresses,
    _status_mark,
    _status_text,
    _text,
    discovery_candidate_table,
    discovery_category_items,
    discovery_inspection_table,
    discovery_table,
    host_scan_tables,
    image_scan_tables,
)

_ILLEGAL_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _now():
    return datetime.now(timezone.utc).isoformat()


class ExcelDateTime:
    """A real Excel date/time value with a readable UTC display format."""

    def __init__(self, value, text, serial):
        self.value = value
        self.text = text
        self.serial = serial

    def __str__(self):
        return self.text


def _parse_datetime(value):
    text = str(value or "").strip()
    if not text or text == "-":
        return None
    raw = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(raw)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _date_cell(value):
    """Return an Excel date cell for ISO timestamps, or readable text."""
    parsed = _parse_datetime(value)
    display = _friendly_time(value) or (str(value).strip() if value else "Not Recorded")
    if parsed is None:
        return display
    epoch = datetime(1899, 12, 30, tzinfo=timezone.utc)
    serial = (parsed - epoch).total_seconds() / 86400.0
    return ExcelDateTime(parsed.isoformat(), display, serial)


def _clean(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "YES" if value else "NO"
    text = export_text(str(value))
    return _ILLEGAL_XML.sub("", text)


def _col_name(index):
    name = ""
    index += 1
    while index:
        index, rem = divmod(index - 1, 26)
        name = chr(65 + rem) + name
    return name


def _sheet_name(title, used):
    base = re.sub(r"[\[\]:*?/\\]", " ", export_text(title or "Sheet")).strip() or "Sheet"
    base = base[:31]
    candidate = base
    counter = 2
    while candidate.lower() in used:
        suffix = " (%d)" % counter
        candidate = base[:31 - len(suffix)] + suffix
        counter += 1
    used.add(candidate.lower())
    return candidate


def _cell_xml(ref, value, style=0):
    raw = value
    if isinstance(raw, ExcelDateTime):
        serial = ("%.10f" % raw.serial).rstrip("0").rstrip(".")
        return '<c r="%s" s="4"><v>%s</v></c>' % (ref, serial)
    value = _clean(value)
    if value == "":
        return '<c r="%s" s="%d"/>' % (ref, style)
    # Numeric values stay numeric so Excel can sum and format them.  A code
    # such as 001 stays text so the leading zeros are never lost.
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return '<c r="%s" s="%d"><v>%s</v></c>' % (ref, style, raw)
    text = str(value)
    try:
        if (
            re.fullmatch(r"-?\d+(?:\.\d+)?", text)
            and len(text) < 16
            and not re.match(r"^-?0\d", text)
        ):
            return '<c r="%s" s="%d"><v>%s</v></c>' % (ref, style, text)
    except Exception:
        pass
    text = neutralize_formula(text)
    return '<c r="%s" s="%d" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>' % (
        ref, style, escape(text),
    )


def _worksheet_xml(rows, bold_rows=(), header_row=False):
    """Build one worksheet with frozen headers, filters and readable widths."""
    lines = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
    ]
    max_cols = max((len(row) for row in rows), default=1) or 1
    widths = [18] * max_cols
    for row in rows:
        for i, value in enumerate(row):
            length = len(_clean(value))
            if length + 2 > widths[i]:
                widths[i] = min(60, length + 2)
    if rows:
        lines.append(
            '<sheetViews><sheetView workbookViewId="0">'
            '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
            '</sheetView></sheetViews>'
        )
    lines.append("<cols>")
    for i, width in enumerate(widths):
        lines.append('<col min="%d" max="%d" width="%d" customWidth="1"/>' % (
            i + 1, i + 1, width,
        ))
    lines.append("</cols>")
    lines.append("<sheetData>")
    for row_index, row in enumerate(rows, start=1):
        if header_row and row_index == 1:
            style = 2
        elif row_index in bold_rows:
            style = 1
        elif header_row and row_index >= 2 and row_index % 2 == 0:
            # Alternating row shading for readable data tables.
            style = 3
        else:
            style = 0
        cells = []
        for col_index, value in enumerate(row):
            if value is None:
                continue
            cells.append(_cell_xml(
                "%s%d" % (_col_name(col_index), row_index), value, style,
            ))
        lines.append('<row r="%d">%s</row>' % (row_index, "".join(cells)))
    lines.append("</sheetData>")
    if header_row and rows and max_cols >= 1:
        last = "%s%d" % (_col_name(max_cols - 1), len(rows))
        lines.append('<autoFilter ref="A1:%s"/>' % last)
    lines.append("</worksheet>")
    return "".join(lines).encode("utf-8")


def _clean_headers(headers):
    """Plain report headings for a data worksheet (no interface emoji)."""
    return [_clean(header) for header in (headers or [])]


def _metadata_sheet_rows(owner, report_type, generated_at, report_meta=None,
                         extra=None):
    rows = [("🏷️ Field", "Value")]
    rows.append(("🏷️ Branding", "⚡ POWERED BY DEIZZEN 001"))
    rows.append(("🏷️ Prepared by line", "Prepared by: DEIZZEN"))
    for key, value in branding_rows(owner, report_type, generated_at):
        rows.append(("🏷️ %s" % key, value))
    rows.append(("🏷️ Project owner", "Deizzen"))
    rows.append(("🏷️ Developed by", "Team Deizzen"))
    for key, value in (report_meta or []):
        rows.append(("🏷️ %s" % key, value))
    for key, value in (extra or []):
        rows.append(("🏷️ %s" % key, value))
    return rows


def build_workbook(sheets, owner=None, report_type=None, generated_at=None,
                   report_meta=None, document_info=True):
    """Return ``(bytes, filename_hint)`` for a branded Excel workbook.

    ``sheets`` is a list of ``(title, headers, rows)`` tuples.  Data sheets
    get a frozen header row, filters and styled header cells.  Branding lives
    on its own Metadata / Document Information sheet, never in data columns.
    """
    used = set()
    info_rows = [["📄 DOCUMENT INFORMATION"]]
    for key, value in branding_rows(
        owner, report_type, generated_at or _now(),
    ):
        info_rows.append(["🏷️ %s" % key, value])
    for key, value in (report_meta or []):
        info_rows.append(["🏷️ %s" % key, value])

    sheet_defs = []
    for title, headers, rows in sheets or []:
        name = _sheet_name(title, used)
        data = [[_clean(header) for header in (headers or [])]]
        for row in rows or []:
            data.append([cell for cell in row])
        if not rows:
            data.append(["No records in this view"])
        sheet_defs.append((name, data, {1}, True))
    if not sheet_defs:
        name = _sheet_name("Report Data", used)
        sheet_defs.append((name, [["No data was recorded."]], {1}, False))
    if document_info:
        info_name = _sheet_name("Document Information", used)
        sheet_defs.insert(0, (info_name, info_rows, {1}, False))

    content_types = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
        '<Default Extension="xml" ContentType="application/xml"/>',
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>',
    ]
    for index in range(1, len(sheet_defs) + 1):
        content_types.append(
            '<Override PartName="/xl/worksheets/sheet%d.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            % index
        )
    content_types.append("</Types>")

    workbook = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">',
        "<sheets>",
    ]
    for index, (name, _data, _bold, _header) in enumerate(sheet_defs, start=1):
        workbook.append(
            '<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (
                escape(name), index, index,
            )
        )
    workbook.append("</sheets></workbook>")

    wb_rels = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">',
    ]
    for index in range(1, len(sheet_defs) + 1):
        wb_rels.append(
            '<Relationship Id="rId%d" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            'Target="worksheets/sheet%d.xml"/>' % (index, index)
        )
    wb_rels.append(
        '<Relationship Id="rId%d" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
        'Target="styles.xml"/>' % (len(sheet_defs) + 1)
    )
    wb_rels.append("</Relationships>")

    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    styles = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<numFmts count="1">'
        '<numFmt numFmtId="164" formatCode="dd/mm/yyyy hh:mm &quot;UTC&quot;"/>'
        "</numFmts>"
        '<fonts count="2">'
        '<font><sz val="11"/><name val="Calibri"/></font>'
        '<font><b/><sz val="11"/><name val="Calibri"/></font>'
        "</fonts>"
        '<fills count="4"><fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFDDEBF7"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFF2F7FC"/></patternFill></fill></fills>'
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="5">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1">'
        '<alignment vertical="top" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1" applyAlignment="1">'
        '<alignment vertical="top" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1">'
        '<alignment vertical="top" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="0" fillId="3" borderId="0" xfId="0" applyFill="1" applyAlignment="1">'
        '<alignment vertical="top" wrapText="1"/></xf>'
        '<xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyAlignment="1">'
        '<alignment vertical="top"/></xf>'
        "</cellXfs>"
        '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
        "</styleSheet>"
    )

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "".join(content_types))
        archive.writestr("_rels/.rels", root_rels)
        archive.writestr("xl/workbook.xml", "".join(workbook))
        archive.writestr("xl/_rels/workbook.xml.rels", "".join(wb_rels))
        archive.writestr("xl/styles.xml", styles)
        for index, (_name, data, bold, header) in enumerate(sheet_defs, start=1):
            archive.writestr(
                "xl/worksheets/sheet%d.xml" % index,
                _worksheet_xml(data, bold, header_row=header),
            )
    return buffer.getvalue()


def branded_xlsx(sheets, owner=None, report_type=None, generated_at=None,
                 report_meta=None, document_info=True):
    return build_workbook(
        sheets, owner=owner, report_type=report_type,
        generated_at=generated_at or _now(), report_meta=report_meta,
        document_info=document_info,
    )


def _dns_detail_sheet(scan):
    dns = scan.get("dns") if isinstance(scan.get("dns"), dict) else {}
    if not dns:
        return None
    rows = []
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "PTR"):
        record = dns.get(rtype)
        if not isinstance(record, dict):
            continue
        values = record.get("values") or []
        ttl = record.get("ttl")
        error = record.get("error")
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
            for text in texts:
                rows.append((rtype, text, ttl if ttl is not None else "", "✅ Record"))
        elif error:
            rows.append((rtype, "", "", f"⚠️ {error}"))
        else:
            rows.append((rtype, "", "", "⚪ No Record"))
    if not rows:
        return None
    return (
        "📡 DNS Records",
        ["📡 Record Type", "🔤 Value", "⏱️ TTL", "📌 Status"],
        rows,
    )


def _tls_detail_sheet(scan):
    try:
        from bot.ui.host_report import CERT_UNAVAILABLE, certificate_state
        state = certificate_state(scan)
    except Exception:
        return None
    observed = bool(
        state.get("state") != CERT_UNAVAILABLE
        or scan.get("tls_version") or scan.get("cert_not_after")
        or scan.get("certificate_error")
    )
    if not observed:
        return None
    headers = [
        "🔐 Certificate Status", "🪪 Subject", "🏛️ Issuer",
        "📅 Valid From", "📅 Valid To", "🔑 TLS Version",
        "🔑 Cipher Suite", "📡 SNI", "✅ Verification",
    ]
    row = (
        _status_mark(state.get("state")),
        scan.get("cert_subject") or "Not Recorded",
        scan.get("cert_issuer") or "Not Recorded",
        _friendly_time(scan.get("cert_not_before")) or str(scan.get("cert_not_before") or "Not Recorded"),
        _friendly_time(scan.get("cert_not_after")) or str(scan.get("cert_not_after") or "Not Recorded"),
        scan.get("tls_version") or "Not Recorded",
        scan.get("cipher_suite") or "Not Recorded",
        scan.get("sni") or "Not Recorded",
        scan.get("tls_verification") or scan.get("trust_status") or "Not Recorded",
    )
    return ("🔐 TLS Certificate", headers, [row])


def _ports_detail_sheet(scan):
    ports = scan.get("ports")
    if not isinstance(ports, list) or not ports:
        return None
    rows = []
    for item in ports:
        if not isinstance(item, dict):
            continue
        rows.append((
            item.get("port"),
            item.get("protocol") or "TCP",
            _status_mark(item.get("status") or "UNKNOWN"),
            item.get("service") or item.get("service_id") or "Not Detected",
            item.get("banner") or item.get("evidence") or "Not Recorded",
        ))
    if not rows:
        return None
    return (
        "🔌 Open Ports",
        ["🚪 Port", "🔌 Protocol", "📊 Status", "🏷️ Service", "📝 Banner"],
        rows,
    )


def _headers_detail_sheet(scan):
    http = scan.get("http") if isinstance(scan.get("http"), dict) else {}
    headers = http.get("headers") if isinstance(http.get("headers"), dict) else {}
    if not headers:
        return None
    rows = [
        (f"🏷️ {str(key)}", str(value))
        for key, value in headers.items()
    ]
    return ("🧾 Response Headers", ["🏷️ Header", "🔤 Value"], rows)


def _redirect_detail_sheet(scan):
    http = scan.get("http") if isinstance(scan.get("http"), dict) else {}
    rows = []
    redirects = http.get("redirects")
    if isinstance(redirects, dict):
        for scheme in ("https", "http"):
            data = redirects.get(scheme) or {}
            for index, hop in enumerate(data.get("hops") or [], start=1):
                if not isinstance(hop, dict):
                    continue
                rows.append((
                    f"{scheme.upper()} {index}",
                    _status_text(hop.get("status")) or "",
                    hop.get("location") or "",
                    hop.get("elapsed_ms") if hop.get("elapsed_ms") is not None else "",
                ))
    intel = http.get("redirect")
    if not rows and isinstance(intel, dict) and intel.get("redirected"):
        rows.append((
            "1",
            _status_text(intel.get("status")) or "",
            intel.get("destination") or intel.get("final_url") or "",
            "",
        ))
    if not rows:
        return None
    return (
        "↪️ Redirect Chain",
        ["↪️ Hop", "🌍 Status", "🎯 Location", "⚡ Time (ms)"],
        rows,
    )


HOST_INVENTORY_HEADERS = [
    "No.", "Hostname", "IP Address", "Record Type", "HTTP Status",
    "HTTPS Status", "Server", "Web Technology", "Classification",
    "Verification Status",
]

SUBDOMAIN_INVENTORY_HEADERS = [
    "No.", "Subdomain", "Parent Domain", "IP Address", "DNS Status",
    "HTTP Status", "HTTPS Status", "Server", "Classification",
    "Verification Status",
]

VERIFIED_HOST_HEADERS = [
    "No.", "Hostname", "IP Address", "HTTP Status", "HTTPS Status",
    "Server", "Technology", "Verification Evidence",
]

PRIORITY_HOST_HEADERS = [
    "No.", "Hostname", "IP Address", "Priority Level", "HTTP Status",
    "HTTPS Status", "Server", "Reason for Priority",
]

REJECTED_HOST_HEADERS = [
    "No.", "Hostname", "IP Address", "Rejection Reason", "Rejection Category",
]


def _record_types(dns, addresses, explicit=None):
    """DNS record types observed for one host. Never invent a record."""
    explicit_text = _first(explicit)
    if explicit_text:
        return explicit_text
    types = []
    if isinstance(dns, dict):
        for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "PTR"):
            value = dns.get(rtype)
            if isinstance(value, dict):
                values = value.get("values") or value.get("records") or []
                if values:
                    types.append(rtype)
            elif value not in (None, "", [], {}):
                types.append(rtype)
    if not types:
        if any(":" not in str(address) for address in addresses):
            types.append("A")
        if any(":" in str(address) for address in addresses):
            types.append("AAAA")
    return ", ".join(dict.fromkeys(types)) or "N/A"


def _addresses_text(addresses):
    return ", ".join(str(value) for value in addresses) if addresses else "Not Resolved"


def _main_dns_status(scan, dns, addresses):
    if addresses:
        return "Resolved"
    namespace = _first(scan.get("namespace"))
    if namespace:
        return namespace
    dns_error = _first(dns.get("error")) if isinstance(dns, dict) else ""
    if dns_error:
        return dns_error
    if isinstance(dns, dict):
        for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "PTR"):
            record = dns.get(rtype)
            if isinstance(record, dict) and _first(record.get("error")):
                return _first(record.get("error"))
    return "Not Resolved"


def _candidate_dns_status(item, addresses):
    if addresses:
        return "Resolved"
    error = _first(item.get("error"))
    if error:
        return error
    status = str(item.get("status") or "").upper()
    if status == "UNRESOLVED":
        return "No DNS record"
    if status == "UNAVAILABLE":
        return "DNS lookup unavailable"
    if status == "REJECTED":
        return "Rejected"
    return "Not Resolved"


def _main_scheme_status(scan, scheme):
    """HTTP or HTTPS result for the scanned host, without guessing."""
    http = scan.get("http") if isinstance(scan.get("http"), dict) else {}
    if not http:
        return "Not Tested"
    value = http.get("%s_status" % scheme)
    if value is not None:
        return _status_text(value)
    errors = [str(error) for error in (http.get("errors") or [])]
    if any(error.lower().startswith(scheme + ":") for error in errors):
        return "No Response"
    return "Not Tested"


def _candidate_scheme_status(item, scheme):
    """HTTP or HTTPS result for one candidate, without guessing."""
    http = item.get("http") if isinstance(item.get("http"), dict) else {}
    attempts = [
        attempt for attempt in (http.get("attempts") or [])
        if isinstance(attempt, dict)
    ]
    matching = [
        attempt for attempt in attempts
        if str(attempt.get("scheme") or "").lower() == scheme
    ]
    if matching:
        attempt = matching[-1]
        status = attempt.get("status")
        if status is not None:
            return _status_text(status)
        if attempt.get("error"):
            return "No Response"
        return "Not Tested"
    value = http.get("%s_status" % scheme)
    if value is not None:
        return _status_text(value)
    if str(http.get("scheme") or "").lower() == scheme and http.get("status") is not None:
        return _status_text(http.get("status"))
    return "Not Tested"


def _main_server(scan, http):
    server_tech = scan.get("server_tech") if isinstance(scan.get("server_tech"), dict) else {}
    headers = http.get("headers") if isinstance(http.get("headers"), dict) else {}
    return _first(
        http.get("server_header"), server_tech.get("server_header"),
        headers.get("server"), headers.get("Server"),
    ) or "Not Detected"


def _candidate_server(item):
    http = item.get("http") if isinstance(item.get("http"), dict) else {}
    for attempt in reversed([
        value for value in (http.get("attempts") or []) if isinstance(value, dict)
    ]):
        server = _first(attempt.get("server"))
        if server:
            return server
    server = _first(item.get("server"), http.get("server"))
    if server:
        return server
    tech = item.get("server_tech")
    if isinstance(tech, dict):
        server = _first(tech.get("server_header"), tech.get("server"))
    elif isinstance(tech, (str, list, tuple, set)):
        server = _first(tech)
    return server or "Not Detected"


def _technology_text(value):
    if isinstance(value, dict):
        value = value.get("technologies") or value.get("technology") or []
    return _first(value) or "Not Detected"


def _verified_evidence(row):
    statuses = []
    for scheme in ("http", "https"):
        status = row.get(scheme + "_status")
        if status not in (None, "", "Not Tested", "No Response"):
            statuses.append("%s %s" % (scheme.upper(), status))
    if statuses:
        return "Verified by real HTTP/HTTPS response (%s)" % ", ".join(statuses)
    return "Verified by recorded host classification"


def _main_rejection_reason(scan, classification):
    dns = scan.get("dns") if isinstance(scan.get("dns"), dict) else {}
    namespace = _first(scan.get("namespace"))
    note = _first(scan.get("namespace_note"))
    if namespace and note and note not in namespace:
        return "%s: %s" % (namespace, note)
    if namespace:
        return namespace
    if note:
        return note
    dns_error = _first(dns.get("error"))
    if dns_error:
        return dns_error
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "PTR"):
        record = dns.get(rtype)
        if isinstance(record, dict) and _first(record.get("error")):
            return _first(record.get("error"))
    errors = []
    for source in (scan.get("errors"), dns.get("errors")):
        if isinstance(source, list):
            errors.extend(str(error) for error in source if str(error).strip())
    if errors:
        return "; ".join(dict.fromkeys(errors))
    return classification


def _host_inventory_records(scan):
    """Build one structured record per discovered host from the scan object."""
    scan = scan if isinstance(scan, dict) else {}
    target = (
        scan.get("host") or scan.get("target") or scan.get("hostname")
        or scan.get("endpoint") or "-"
    )
    dns = scan.get("dns") if isinstance(scan.get("dns"), dict) else {}
    http = scan.get("http") if isinstance(scan.get("http"), dict) else {}
    sub_block = scan.get("subdomains") if isinstance(scan.get("subdomains"), dict) else {}
    try:
        from bot.handlers.scan_nav import (
            HOST_DEAD, HOST_WORKING, host_classification,
        )
        classification = host_classification(scan)
    except Exception:
        HOST_DEAD = "DEAD / NON-RESOLVING"
        HOST_WORKING = "WORKING / REACHABLE"
        classification = str(scan.get("classification") or scan.get("status") or "INCONCLUSIVE")
    addresses = _scan_addresses(scan, dns)
    interrupted = is_interrupted_scan_status(scan.get("status"))
    if classification == HOST_WORKING:
        verification = "VERIFIED"
    elif classification == HOST_DEAD and not interrupted:
        verification = "REJECTED"
    else:
        verification = "UNVERIFIED"
    main_row = {
        "hostname": str(target),
        "parent_domain": _first(sub_block.get("domain"), target),
        "addresses": addresses,
        "record_type": _record_types(dns, addresses),
        "dns_status": _main_dns_status(scan, dns, addresses),
        "http_status": _main_scheme_status(scan, "http"),
        "https_status": _main_scheme_status(scan, "https"),
        "server": _main_server(scan, http),
        "technology": _technology_text(scan.get("server_tech")),
        "classification": classification,
        "verification": verification,
        "priority": False,
        "priority_level": "N/A",
        "priority_reason": "Not a priority host",
        "rejection_reason": (
            _main_rejection_reason(scan, classification) if verification == "REJECTED" else ""
        ),
        "rejection_category": "HOST CLASSIFICATION" if verification == "REJECTED" else "",
        "is_main": True,
        "candidate": None,
        "verification_evidence": "",
    }
    main_row["verification_evidence"] = (
        _verified_evidence(main_row) if verification == "VERIFIED" else ""
    )

    raw_candidates = []
    for key in ("candidates", "subdomains"):
        for item in sub_block.get(key) or []:
            if isinstance(item, dict) and item.get("host"):
                raw_candidates.append(item)
            elif isinstance(item, str) and item.strip():
                raw_candidates.append({"host": item.strip()})
    for item in sub_block.get("special_candidate_records") or []:
        if isinstance(item, dict) and item.get("host"):
            raw_candidates.append(item)
    for item in sub_block.get("rejected") or []:
        if isinstance(item, dict) and item.get("host"):
            raw_candidates.append({
                **item,
                "status": item.get("status") or "REJECTED",
                "_explicit_rejected": True,
            })
        elif isinstance(item, str) and item.strip():
            raw_candidates.append({
                "host": item.strip(), "status": "REJECTED",
                "_explicit_rejected": True,
            })

    try:
        from bot.ui import discovery_view
    except Exception:  # pragma: no cover - import fallback
        discovery_view = None

    rows = [main_row]
    candidate_rows = []
    seen = {str(target).strip().lower()}
    for item in raw_candidates:
        hostname = str(item.get("host") or "").strip()
        if not hostname or hostname.lower() in seen:
            continue
        seen.add(hostname.lower())
        addresses = [str(value) for value in (item.get("addresses") or []) if str(value).strip()]
        status = str(item.get("status") or "UNVERIFIED").upper()
        confirmed_nxdomain = candidate_is_confirmed_nxdomain(item)
        if item.get("_explicit_rejected"):
            confirmed_nxdomain = confirmed_nxdomain or is_confirmed_nxdomain(
                error=item.get("error"), reason=item.get("reason"),
                namespace=item.get("namespace"),
            )
        explicit_rejected = (
            not interrupted
            and confirmed_nxdomain
            and (bool(item.get("_explicit_rejected")) or status in ("REJECTED", "UNRESOLVED"))
        )
        category = None
        if discovery_view is not None:
            try:
                category = discovery_view.candidate_category(item)
            except Exception:
                category = None
        if explicit_rejected:
            verification = "REJECTED"
        elif category in (
            getattr(discovery_view, "VERIFIED", "verified"),
            getattr(discovery_view, "PRIORITY", "priority"),
        ) or (category is None and status == "LIVE"):
            verification = "VERIFIED"
        else:
            verification = "UNVERIFIED"
        if interrupted and verification == "REJECTED":
            verification = "UNVERIFIED"

        if item.get("_explicit_rejected") and verification == "REJECTED":
            classification_label = "REJECTED"
            reason = _first(item.get("reason"), item.get("error")) or "DNS negative answer: nxdomain"
            rejection_category = "DISCOVERY REJECTION"
        elif item.get("_explicit_rejected"):
            classification_label = "UNVERIFIED - DNS result not confirmed"
            reason = _first(item.get("reason"), item.get("error")) or "Not verified"
            rejection_category = ""
        elif discovery_view is not None:
            try:
                classification_label = discovery_view.candidate_label(item)
            except Exception:
                classification_label = _status_mark(status)
            try:
                reason = discovery_view.candidate_reason(item)
            except Exception:
                reason = _first(item.get("error")) or classification_label
            if verification == "REJECTED":
                rejection_category = "DNS NEGATIVE ANSWER"
            else:
                rejection_category = ""
        else:
            classification_label = _status_mark(status)
            reason = _first(item.get("error")) or classification_label
            rejection_category = "DNS NEGATIVE ANSWER" if verification == "REJECTED" else ""

        priority_item = bool(
            discovery_view.is_priority(item) if discovery_view is not None
            else (verification == "VERIFIED" and item.get("priority"))
        )
        if verification != "VERIFIED":
            priority_item = False
        evidence = item.get("priority_evidence") if isinstance(item.get("priority_evidence"), dict) else {}
        priority_reason = _first(evidence.get("reason"), reason)
        priority_level = _first(item.get("priority_level"), "QUALIFIED PRIORITY")
        technology = _first(item.get("web_technology"), item.get("technologies"))
        if not technology and item.get("server_tech") is not None:
            technology = _technology_text(item.get("server_tech"))
        row = {
            "hostname": hostname,
            "parent_domain": _first(item.get("parent"), sub_block.get("domain"), target),
            "addresses": addresses,
            "record_type": _record_types(item.get("dns"), addresses, item.get("record_type")),
            "dns_status": _candidate_dns_status(item, addresses),
            "http_status": _candidate_scheme_status(item, "http"),
            "https_status": _candidate_scheme_status(item, "https"),
            "server": _candidate_server(item),
            "technology": technology or "Not Detected",
            "classification": classification_label,
            "verification": verification,
            "priority": priority_item,
            "priority_level": priority_level,
            "priority_reason": priority_reason,
            "rejection_reason": reason if verification == "REJECTED" else "",
            "rejection_category": rejection_category,
            "is_main": False,
            "candidate": item,
            "verification_evidence": reason if verification == "VERIFIED" else "",
        }
        rows.append(row)
        candidate_rows.append(row)

    verified_rows = [row for row in rows if row["verification"] == "VERIFIED"]
    priority_rows = [row for row in rows if row["priority"]]
    rejected_rows = [row for row in rows if row["verification"] == "REJECTED"]
    counts = count_inventory_records(rows)
    return {
        "rows": rows,
        "candidates": candidate_rows,
        "verified": verified_rows,
        "priority": priority_rows,
        "rejected": rejected_rows,
        "counts": counts,
        "unverified_count": counts["unverified"],
        "classification": classification,
        "target": str(target),
    }


def _numbered_rows(rows):
    return [
        ["%03d" % index, *values]
        for index, values in enumerate(rows, start=1)
    ]


def host_scan_xlsx(scan, job_id=None, owner=None, scan_type="HOST_SCAN",
                   generated_at=None):
    """Structured host workbook: one row per host or subdomain candidate."""
    scan = scan if isinstance(scan, dict) else {}
    generated = generated_at or _now()
    _sections, meta, report_type = host_scan_tables(scan, job_id, scan_type)
    records = _host_inventory_records(scan)
    rows = records["rows"]
    candidates = records["candidates"]
    verified = records["verified"]
    priority = records["priority"]
    rejected = records["rejected"]
    counts = records["counts"]
    target = records["target"]
    classification = records["classification"]
    status_text = _status_mark(scan.get("status") or "UNKNOWN")
    reference = job_id or scan.get("job_id") or "-"

    summary_text = (
        "Target %s: %s. %d discovered hosts: %d verified, %d priority, "
        "%d unverified, %d rejected. Classification: %s. "
        "Priority is a subset of verified: %s." % (
            target, status_text, counts["discovered"], counts["verified"],
            counts["priority"], counts["unverified"], counts["rejected"],
            classification,
            "YES" if counts["priority_subset_of_verified"] else "NO",
        )
    )
    summary_rows = [
        ("Scan Target", target),
        ("Scan ID", reference),
        ("Scan Start Time", _date_cell(
            scan.get("started_at") or scan.get("timestamp") or scan.get("created_at")
        )),
        ("Scan Completion Time", _date_cell(
            scan.get("completed_at") or scan.get("finished_at")
        )),
        ("Scan Status", status_text),
        ("Classification", classification),
        ("Total Discovered Hosts", counts["discovered"]),
        ("Verified Hosts", counts["verified"]),
        ("Priority Hosts", counts["priority"]),
        ("Unverified Hosts", counts["unverified"]),
        ("Rejected Hosts", counts["rejected"]),
        ("Scan Summary", summary_text),
    ]
    host_values = [
        [
            row["hostname"], _addresses_text(row["addresses"]),
            row["record_type"], row["http_status"], row["https_status"],
            row["server"], row["technology"], row["classification"],
            row["verification"],
        ]
        for row in rows
    ]
    sheets = [
        ("Scan Summary", ["Field", "Value"], summary_rows),
        ("Host Inventory", HOST_INVENTORY_HEADERS, _numbered_rows(host_values)),
    ]
    if candidates:
        subdomain_values = [
            [
                row["hostname"], row["parent_domain"],
                _addresses_text(row["addresses"]), row["dns_status"],
                row["http_status"], row["https_status"], row["server"],
                row["classification"], row["verification"],
            ]
            for row in candidates
        ]
        sheets.append((
            "Subdomain Inventory", SUBDOMAIN_INVENTORY_HEADERS,
            _numbered_rows(subdomain_values),
        ))
    if verified:
        verified_values = [
            [
                row["hostname"], _addresses_text(row["addresses"]),
                row["http_status"], row["https_status"], row["server"],
                row["technology"], row["verification_evidence"],
            ]
            for row in verified
        ]
        sheets.append((
            "Verified Hosts", VERIFIED_HOST_HEADERS,
            _numbered_rows(verified_values),
        ))
    if priority:
        priority_values = [
            [
                row["hostname"], _addresses_text(row["addresses"]),
                row["priority_level"], row["http_status"], row["https_status"],
                row["server"], row["priority_reason"],
            ]
            for row in priority
        ]
        sheets.append((
            "Priority Hosts", PRIORITY_HOST_HEADERS,
            _numbered_rows(priority_values),
        ))
    if rejected:
        rejected_values = [
            [
                row["hostname"], _addresses_text(row["addresses"]),
                row["rejection_reason"], row["rejection_category"],
            ]
            for row in rejected
        ]
        sheets.append((
            "Rejected Hosts", REJECTED_HOST_HEADERS,
            _numbered_rows(rejected_values),
        ))
    for optional in (
        _dns_detail_sheet(scan),
        _tls_detail_sheet(scan),
        _ports_detail_sheet(scan),
        _headers_detail_sheet(scan),
        _redirect_detail_sheet(scan),
    ):
        if optional is not None:
            sheets.append(optional)
    metadata = _metadata_sheet_rows(
        owner, report_type, generated, report_meta=meta,
        extra=[
            ("Export date and time", generated),
            ("Scan ID", reference),
            ("Field definitions",
             "Scan Summary uses two columns for scan metadata. Host Inventory "
             "has one row per discovered host. Subdomain Inventory has one row "
             "per discovered subdomain candidate. Verified, Priority and Rejected "
             "Hosts contain only records that qualify; a missing sheet means no "
             "such records were found. Technical detail sheets hold observed DNS, "
             "TLS, port, header and redirect evidence."),
            ("Source", "DEIZZEN HOSTINTEL Host Scanner"),
            ("Report", "Prepared by DEIZZEN"),
        ],
    )
    sheets.append(("🏷️ Metadata", ["🏷️ Field", "Value"], metadata))
    return branded_xlsx(
        sheets, owner=owner, report_type=report_type,
        generated_at=generated, document_info=False,
    )


def discovery_workbook_sheets(payload, owner=None, generated_at=None):
    """The agreed six-sheet discovery dataset.  Overview first, Metadata last."""
    payload = payload or {}
    result = payload.get("discovery") or {}
    observed = payload.get("timestamp") or result.get("observed_at") or "-"
    finished = payload.get("finished_at") or result.get("finished_at") or "-"
    status = (payload.get("status") or "-")
    verified = discovery_category_items(payload, "verified")
    priority = discovery_category_items(payload, "priority")
    unverified = discovery_category_items(payload, "unverified")
    rejected = discovery_category_items(payload, "rejected")
    from reports.inventory_counts import discovery_counts
    counts = discovery_counts(payload)
    target = result.get("domain") or payload.get("domain") or "-"
    overview = [
        ("🎯 Scan target", target),
        ("🆔 Scan ID", payload.get("job_id") or "-"),
        ("📅 Scan start time", _friendly_time(observed) or str(observed)),
        ("📅 Scan completion time", _friendly_time(finished) or str(finished)),
        ("📋 Scan status", _status_mark(status)),
        ("📊 Total discovered hosts", counts["discovered"]),
        ("✅ Verified hosts", counts["verified"]),
        ("⭐ Priority hosts", counts["priority"]),
        ("⚠️ Unverified hosts", counts["unverified"]),
        ("❌ Rejected hosts", counts["rejected"]),
        ("📈 Scan summary",
         "Target %s · %d candidates checked · %d verified · %d priority · %d unverified · %d rejected" % (
             target, counts["discovered"], counts["verified"], counts["priority"],
             counts["unverified"], counts["rejected"],
         )),
    ]
    generated = generated_at or _now()
    metadata = _metadata_sheet_rows(
        owner, "Subdomain Discovery Report", generated,
        report_meta=[
            ("Export date and time", generated),
            ("Scan ID", payload.get("job_id") or "-"),
            ("Field definitions",
             "Host-category worksheets use the concise registry layout: "
             "A No., B Host, C IP, D HTTP, E Server, F System, G CDN, "
             "H Subdomains, I Date, J Status, K Reason. Each row is one "
             "discovered host and column A starts at 001."),
            ("Source", "DEIZZEN HOSTINTEL Subdomain Discovery"),
            ("Report", "Prepared by DEIZZEN"),
        ],
    )
    return [
        ("📊 Overview", ["🏷️ Field", "Value"], overview),
        ("✅ Verified Hosts", DISCOVERY_HEADERS, verified),
        ("⭐ Priority Hosts", DISCOVERY_HEADERS, priority),
        ("⚠️ Unverified Hosts", DISCOVERY_HEADERS, unverified),
        ("❌ Rejected Hosts", DISCOVERY_HEADERS, rejected),
        ("🏷️ Metadata", ["🏷️ Field", "Value"], metadata),
    ]


def discovery_xlsx(payload, owner=None, generated_at=None):
    """Genuine multi-worksheet discovery workbook with real scan data."""
    sheets = discovery_workbook_sheets(payload, owner=owner, generated_at=generated_at)
    return branded_xlsx(
        sheets, owner=owner, report_type="Subdomain Discovery Report",
        generated_at=generated_at or _now(), document_info=False,
    )


def admin_xlsx(sheets, title, owner=None, generated_at=None, report_meta=None):
    """Shared Admin Panel workbook: Overview first, Metadata last, data only."""
    prepared = list(sheets or [])
    generated = generated_at or _now()
    meta_rows = _metadata_sheet_rows(
        owner, title, generated, report_meta=report_meta,
        extra=[
            ("Export date and time", generated),
            ("Report", "Prepared by DEIZZEN"),
            ("Field definitions",
             "Each operational worksheet is one table with a header row; "
             "each row is one record from the matching Admin Panel section."),
        ],
    )
    prepared.append(("🏷️ Metadata", ["🏷️ Field", "Value"], meta_rows))
    return branded_xlsx(
        prepared, owner=owner, report_type=title,
        generated_at=generated, document_info=False,
    )


def discovery_candidate_xlsx(payload, number, owner=None, generated_at=None):
    rows, meta = discovery_candidate_table(payload, number)
    generated = generated_at or _now()
    metadata = _metadata_sheet_rows(
        owner, "Subdomain Discovery Candidate Report", generated,
        report_meta=meta,
        extra=[("Export date and time", generated), ("Report", "Prepared by DEIZZEN")],
    )
    return branded_xlsx(
        [
            ("🔍 Candidate Evidence", ["🏷️ Field", "🔤 Value"], rows),
            ("🏷️ Metadata", ["🏷️ Field", "Value"], metadata),
        ],
        owner=owner, report_type="Subdomain Discovery Candidate Report",
        generated_at=generated, document_info=False,
    )


def discovery_inspection_xlsx(payload, batch, scans=None, owner=None,
                              generated_at=None):
    headers, rows, meta = discovery_inspection_table(payload, batch, scans)
    generated = generated_at or _now()
    metadata = _metadata_sheet_rows(
        owner, "Discovery Inspection Report", generated,
        report_meta=meta,
        extra=[("Export date and time", generated), ("Report", "Prepared by DEIZZEN")],
    )
    return branded_xlsx(
        [
            ("🧪 Host Inspections", headers, rows),
            ("🏷️ Metadata", ["🏷️ Field", "Value"], metadata),
        ],
        owner=owner, report_type="Discovery Inspection Report",
        generated_at=generated, document_info=False,
    )


def image_scan_xlsx(scan, owner=None, generated_at=None):
    """Image report workbook built from the shared report model."""
    from reports.report_model import image_report_model

    generated = generated_at or _now()
    model = image_report_model(scan, owner=owner, generated_at=generated)
    sheets = []
    information_sheet = None
    for title, headers, rows in model["sections"]:
        clean_title = title.title()
        sheet = (clean_title, _clean_headers(headers), rows)
        if title == "REPORT INFORMATION":
            # Keep report identity off the first data worksheet; it still has
            # its own clearly named sheet before Metadata.
            information_sheet = sheet
        else:
            sheets.append(sheet)
    if information_sheet is not None:
        sheets.append(information_sheet)
    metadata = _metadata_sheet_rows(
        owner, "Image Scanner Report", generated,
        report_meta=[
            ("Image scan reference", model["reference"]),
            ("Export date and time", generated),
            ("Report", "Prepared by DEIZZEN"),
            ("Field definitions",
             "Each worksheet is one report section from the shared image "
             "report model. Extracted Targets keeps full hostnames and URLs."),
        ],
    )
    sheets.append(("🏷️ Metadata", ["🏷️ Field", "Value"], metadata))
    return branded_xlsx(
        sheets, owner=owner, report_type="Image Scanner Report",
        generated_at=generated, document_info=False,
    )


def history_xlsx(rows, owner=None, generated_at=None):
    """Scan and image history as a structured spreadsheet."""
    headers = ["🆔 Reference", "🗂️ Type", "🎯 Target", "📋 Status", "🕒 Created At"]
    data = [
        (
            row.get("ref") or row.get("reference") or "",
            row.get("kind") or row.get("type") or "",
            row.get("target") or "",
            _status_mark(row.get("status") or "UNKNOWN"),
            _friendly_time(row.get("created_at")),
        )
        for row in (rows or [])
    ]
    generated = generated_at or _now()
    metadata = _metadata_sheet_rows(
        owner, "Scan History Export", generated,
        report_meta=[("Records", len(data))],
        extra=[("Export date and time", generated), ("Report", "Prepared by DEIZZEN")],
    )
    return branded_xlsx(
        [
            ("📚 Scan History", headers, data),
            ("🏷️ Metadata", ["🏷️ Field", "Value"], metadata),
        ],
        owner=owner, report_type="Scan History Export",
        generated_at=generated, document_info=False,
    )
