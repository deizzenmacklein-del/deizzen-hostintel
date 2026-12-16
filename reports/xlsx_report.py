"""Genuine Excel ``.xlsx`` exports for DEIZZEN HOSTINTEL.

The workbook is written with the OOXML format directly (zip + XML), so it
needs no optional Excel package.  The first sheet is a clean Document
Information sheet with the shared brand and contact details; every data sheet
starts with a real header row, so structured data is never mixed with branding
rows.  Files open in Microsoft Excel and LibreOffice.
"""
import io
import re
import zipfile
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reports.branding import branding_rows
from reports.branding import branding_rows as _branding_rows
from reports.csv_report import (
    DISCOVERY_HEADERS,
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


def _clean(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "YES" if value else "NO"
    text = str(value)
    return _ILLEGAL_XML.sub("", text)


def _col_name(index):
    name = ""
    index += 1
    while index:
        index, rem = divmod(index - 1, 26)
        name = chr(65 + rem) + name
    return name


def _sheet_name(title, used):
    base = re.sub(r"[\[\]:*?/\\]", " ", str(title or "Sheet")).strip() or "Sheet"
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
    value = _clean(value)
    if value == "":
        return '<c r="%s" s="%d"/>' % (ref, style)
    # Numeric values stay numeric so Excel can sum and format them.
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return '<c r="%s" s="%d"><v>%s</v></c>' % (ref, style, value)
    text = str(value)
    try:
        if re.fullmatch(r"-?\d+(?:\.\d+)?", text) and len(text) < 16:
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
    if header_row and rows and max_cols > 1:
        last = "%s%d" % (_col_name(max_cols - 1), len(rows))
        lines.append('<autoFilter ref="A1:%s"/>' % last)
    lines.append("</worksheet>")
    return "".join(lines).encode("utf-8")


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
        # Document Information stays first so the brand is visible on open.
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
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
        '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'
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


def host_scan_xlsx(scan, job_id=None, owner=None, scan_type="HOST_SCAN",
                   generated_at=None):
    sections, meta, report_type = host_scan_tables(scan, job_id, scan_type)
    # Host scan data is split into readable sheets by section name.
    grouped = {}
    order = []
    for title, headers, rows in sections:
        for row in rows:
            section_name = str(row[0] if row else "Scan Data")
            sheet_title = ("%s %s" % ("Scan Data", section_name)).strip()
            if sheet_title not in grouped:
                grouped[sheet_title] = []
                order.append(sheet_title)
            grouped[sheet_title].append(row)
    sheets = []
    if order:
        for title in order:
            sheets.append((title, ["Section", "Record type", "Field", "Value"], grouped[title]))
    else:
        for title, headers, rows in sections:
            sheets.append((title, headers, rows))
    return branded_xlsx(
        sheets, owner=owner, report_type=report_type,
        generated_at=generated_at or _now(), report_meta=meta,
    )


def discovery_workbook_sheets(payload, owner=None, generated_at=None):
    """The agreed six-sheet discovery dataset.  Data first, Metadata last."""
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
    overview = [
        ("🎯 Original target", result.get("domain") or payload.get("domain") or "-"),
        ("🆔 Scan ID", payload.get("job_id") or "-"),
        ("▶️ Scan start time", observed),
        ("⏱️ Scan completion time", finished),
        ("📋 Scan status", status),
        ("🔎 Total discovered", len(candidates)),
        ("✅ Verified count", len(verified)),
        ("⭐ Priority count", len(priority)),
        ("⚠️ Unverified count", len(unverified)),
        ("❌ Rejected count", len(rejected)),
        ("🧠 Scan summary",
         "Target %s · %d candidates checked · %d verified · %d priority · %d unverified · %d rejected" % (
             result.get("domain") or payload.get("domain") or "-",
             len(candidates), len(verified), len(priority), len(unverified), len(rejected),
         )),
    ]
    metadata = [
        ("Brand", "DEIZZEN HOSTINTEL"),
        ("Powered by", "DEIZZEN 001"),
        ("Report type", "Subdomain Discovery Report"),
        ("Prepared at", generated_at or _now()),
    ]
    for key, value in _branding_rows(owner, "Subdomain Discovery Report", generated_at or _now()):
        metadata.append((key, value))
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
    meta_rows = [("🏷️ Field", "Value")]
    for key, value in _branding_rows(owner, title, generated_at or _now()):
        meta_rows.append(("🏷️ %s" % key, value))
    for key, value in (report_meta or []):
        meta_rows.append(("🏷️ %s" % key, value))
    prepared.append(("🏷️ Metadata", ["🏷️ Field", "Value"], meta_rows))
    return branded_xlsx(
        prepared, owner=owner, report_type=title,
        generated_at=generated_at or _now(), document_info=False,
    )


def discovery_candidate_xlsx(payload, number, owner=None, generated_at=None):
    rows, meta = discovery_candidate_table(payload, number)
    return branded_xlsx(
        [("Candidate Evidence", ["Field", "Value"], rows)],
        owner=owner, report_type="Subdomain Discovery Candidate Report",
        generated_at=generated_at or _now(), report_meta=meta,
    )


def discovery_inspection_xlsx(payload, batch, scans=None, owner=None,
                              generated_at=None):
    headers, rows, meta = discovery_inspection_table(payload, batch, scans)
    return branded_xlsx(
        [("Host Inspections", headers, rows)],
        owner=owner, report_type="Discovery Inspection Report",
        generated_at=generated_at or _now(), report_meta=meta,
    )


def image_scan_xlsx(scan, owner=None, generated_at=None):
    sections, meta = image_scan_tables(scan)
    sheets = []
    for title, headers, rows in sections:
        clean_title = title.replace("🖼️ ", "").replace("🔗 ", "").strip() or "Image Data"
        sheets.append((clean_title, headers, rows))
    return branded_xlsx(
        sheets, owner=owner, report_type="Image Scanner Report",
        generated_at=generated_at or _now(), report_meta=meta,
    )


def history_xlsx(rows, owner=None, generated_at=None):
    """Scan and image history as a structured spreadsheet."""
    headers = ["Reference", "Type", "Target", "Status", "Created at"]
    data = [
        (
            row.get("ref") or row.get("reference") or "",
            row.get("kind") or row.get("type") or "",
            row.get("target") or "",
            row.get("status") or "",
            row.get("created_at") or "",
        )
        for row in (rows or [])
    ]
    meta = [("Records", len(data))]
    return branded_xlsx(
        [("Scan History", headers, data)],
        owner=owner, report_type="Scan History Export",
        generated_at=generated_at or _now(), report_meta=meta,
    )
