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

from reports.branding import branding_rows, export_text
from reports.csv_report import (
    DISCOVERY_HEADERS,
    HOST_REGISTRY_HEADERS,
    _friendly_time,
    _status_mark,
    _status_text,
    discovery_candidate_table,
    discovery_category_items,
    discovery_inspection_table,
    discovery_table,
    host_detail_rows,
    host_registry_row,
    host_registry_table,
    host_scan_tables,
    image_scan_tables,
)

_ILLEGAL_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _now():
    return datetime.now(timezone.utc).isoformat()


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
        '<fonts count="2">'
        '<font><sz val="11"/><name val="Calibri"/></font>'
        '<font><b/><sz val="11"/><name val="Calibri"/></font>'
        "</fonts>"
        '<fills count="3"><fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFDDEBF7"/></patternFill></fill></fills>'
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="3">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1">'
        '<alignment vertical="top" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1" applyAlignment="1">'
        '<alignment vertical="top" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1">'
        '<alignment vertical="top" wrapText="1"/></xf>'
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


def _host_details_sheet(scan, job_id=None, scan_type=None):
    """Supplementary detailed host information kept out of columns A-I."""
    details = host_detail_rows(scan, job_id=job_id, scan_type=scan_type)
    if not details:
        return None
    return ("🧾 Host Details", ["🏷️ Field", "🔤 Value"], details)


def _subdomains_detail_sheet(scan):
    block = scan.get("subdomains")
    if not isinstance(block, dict):
        return None
    candidates = [item for item in block.get("candidates") or [] if isinstance(item, dict)]
    if not candidates:
        return None
    parent = str(
        scan.get("host") or scan.get("target") or scan.get("hostname")
        or block.get("domain") or "-"
    )
    rows = []
    for index, item in enumerate(candidates, start=1):
        addresses = item.get("addresses") or []
        rows.append((
            f"{index:03d}",
            parent,
            item.get("host") or "-",
            ", ".join(str(value) for value in addresses) if addresses else "Not Resolved",
            _status_mark(item.get("status") or "UNKNOWN"),
            item.get("error") or (item.get("priority_evidence") or {}).get("reason") or "None",
        ))
    return (
        "🔎 Subdomains",
        ["🔢 No.", "🌐 Parent Host", "🔎 Subdomain", "📡 IP", "📊 Status", "📌 Reason"],
        rows,
    )


def host_scan_xlsx(scan, job_id=None, owner=None, scan_type="HOST_SCAN",
                   generated_at=None):
    """Horizontal host registry workbook with Overview and Metadata sheets."""
    scan = scan if isinstance(scan, dict) else {}
    generated = generated_at or _now()
    sections, meta, report_type = host_scan_tables(scan, job_id, scan_type)
    headers, registry_rows = host_registry_table(scan, job_id=job_id, scan_type=scan_type)
    target = (
        scan.get("host") or scan.get("target") or scan.get("hostname")
        or scan.get("endpoint") or "-"
    )
    http = scan.get("http") if isinstance(scan.get("http"), dict) else {}
    addresses = [
        str(value) for rtype in ("A", "AAAA")
        for value in ((scan.get("dns") or {}).get(rtype) or {}).get("values") or []
    ] if isinstance(scan.get("dns"), dict) else []
    if not addresses and scan.get("ip"):
        addresses = [str(scan.get("ip"))]
    status = scan.get("status") or "UNKNOWN"
    try:
        from bot.handlers.scan_nav import host_classification, host_is_dead
        classification = host_classification(scan)
        dead = host_is_dead(scan)
        verified = classification == "WORKING / REACHABLE"
    except Exception:
        classification = str(scan.get("classification") or status)
        dead = False
        verified = bool(http.get("http_status") or http.get("https_status"))
    sub_block = scan.get("subdomains") if isinstance(scan.get("subdomains"), dict) else {}
    sub_candidates = [item for item in sub_block.get("candidates") or [] if isinstance(item, dict)]
    total_hosts = 1 + len({str(item.get("host")) for item in sub_candidates if item.get("host")} - {str(target)})
    scanned_verified = 1 if verified else 0
    sub_verified = sum(
        1 for item in sub_candidates
        if str(item.get("status") or "").upper() == "LIVE"
    )
    priority_hosts = sum(
        1 for item in sub_candidates
        if str(item.get("status") or "").upper() == "LIVE" and (
            item.get("priority") or item.get("priority_evidence")
        )
    )
    unverified = max(0, total_hosts - scanned_verified - sub_verified - (1 if dead else 0))
    rejected = 1 if dead else sum(
        1 for item in sub_candidates
        if str(item.get("status") or "").upper() == "UNRESOLVED"
    )
    summary = (
        f"Target {target} · HTTP {_status_text(http.get('http_status')) or 'Not Tested'}"
        f" · HTTPS {_status_text(http.get('https_status')) or 'Not Tested'}"
        f" · {classification} · {len(addresses)} address(es)"
        f" · {len(sub_candidates)} related subdomain candidate(s)"
    )
    overview_rows = [
        ("🎯 Scan target", target),
        ("🆔 Scan ID", job_id or scan.get("job_id") or "-"),
        ("📅 Scan start time", _friendly_time(
            scan.get("started_at") or scan.get("timestamp") or scan.get("created_at")
        ) or "Not Recorded"),
        ("📅 Scan completion time", _friendly_time(
            scan.get("completed_at") or scan.get("finished_at")
        ) or "Not Recorded"),
        ("📋 Scan status", _status_mark(status)),
        ("📊 Total discovered hosts", total_hosts),
        ("✅ Verified hosts", scanned_verified + sub_verified),
        ("⭐ Priority hosts", priority_hosts),
        ("⚠️ Unverified hosts", unverified),
        ("❌ Rejected hosts", rejected),
        ("📈 Scan summary", summary),
        ("📊 Classification", classification),
    ]
    # Shared report model: the same findings, classification and branding as
    # the PDF and CSV, kept on clearly separated worksheets.
    from reports.report_model import host_report_model

    model = host_report_model(
        scan, job_id=job_id, owner=owner, scan_type="Host Scanner",
        generated_at=generated,
    )
    finding_rows = []
    for section in model["sections"]:
        for label, value in section["rows"]:
            finding_rows.append((section["title"], label, value))
    for index, error in enumerate(model["warnings"]):
        finding_rows.append(("WARNINGS", "Warning %d" % (index + 1), error))
    findings_sheet = (
        ("Findings", ["Section", "Field", "Value"], finding_rows)
        if finding_rows else None
    )
    classification_sheet = (
        ("Final Classification", ["Field", "Value"], model["final_classification"])
    )
    sheets = [
        ("📊 Overview", ["🏷️ Field", "Value"], overview_rows),
        ("🌐 Main Host Registry", headers, registry_rows),
        _host_details_sheet(scan, job_id=job_id, scan_type=scan_type),
        findings_sheet,
        classification_sheet,
    ]
    sheets = [sheet for sheet in sheets if sheet is not None]
    for optional in (
        _dns_detail_sheet(scan),
        _tls_detail_sheet(scan),
        _ports_detail_sheet(scan),
        _headers_detail_sheet(scan),
        _redirect_detail_sheet(scan),
        _subdomains_detail_sheet(scan),
    ):
        if optional is not None:
            sheets.append(optional)
    metadata = _metadata_sheet_rows(
        owner, report_type, generated, report_meta=meta,
        extra=[
            ("Export date and time", generated),
            ("Scan ID", job_id or scan.get("job_id") or "-"),
            ("Field definitions",
             "The Main Host Registry uses concise columns A-I: "
             "A No., B Host, C IP, D HTTP, E Server, F System, G CDN, "
             "H Subdomains, I Date. Each row is one host and column A starts "
             "at 001. Full names and subdomains are preserved. Additional "
             "technical fields are on the Host Details and related detail "
             "worksheets."),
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
    candidates = result.get("candidates") or []
    verified = discovery_category_items(payload, "verified")
    priority = discovery_category_items(payload, "priority")
    unverified = discovery_category_items(payload, "unverified")
    rejected = discovery_category_items(payload, "rejected")
    target = result.get("domain") or payload.get("domain") or "-"
    overview = [
        ("🎯 Scan target", target),
        ("🆔 Scan ID", payload.get("job_id") or "-"),
        ("📅 Scan start time", _friendly_time(observed) or str(observed)),
        ("📅 Scan completion time", _friendly_time(finished) or str(finished)),
        ("📋 Scan status", _status_mark(status)),
        ("📊 Total discovered hosts", len(candidates)),
        ("✅ Verified hosts", len(verified)),
        ("⭐ Priority hosts", len(priority)),
        ("⚠️ Unverified hosts", len(unverified)),
        ("❌ Rejected hosts", len(rejected)),
        ("📈 Scan summary",
         "Target %s · %d candidates checked · %d verified · %d priority · %d unverified · %d rejected" % (
             target, len(candidates), len(verified), len(priority),
             len(unverified), len(rejected),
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
