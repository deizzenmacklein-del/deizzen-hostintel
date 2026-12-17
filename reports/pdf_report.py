"""Modern PDF dashboard for DEIZZEN HOSTINTEL intelligence reports.

The report is built from the scan result itself, not from the plain-text
export.  It uses colour, clear sections, clickable links and real emoji glyphs
from an embedded Noto Emoji subset, so no default-font squares appear.
"""
import io
import os
import re
from xml.sax.saxutils import escape

from bot.ui import emoji as _registry

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Frame,
    NextPageTemplate,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from reports.branding import (
    BRAND,
    CONTACT_PHONE,
    PREPARED_BY,
    TELEGRAM_USERNAME,
    WHATSAPP,
    WHATSAPP_USERNAME,
    export_text,
    owner_label,
)

FONT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts")
EMOJI_FONT = "NotoEmoji"

NAVY = colors.HexColor("#0E1B2E")
BLUE = colors.HexColor("#1E5AA8")
TEAL = colors.HexColor("#0FA3A3")
GREEN = colors.HexColor("#12A150")
RED = colors.HexColor("#D93F3F")
AMBER = colors.HexColor("#B77900")
GRAY = colors.HexColor("#5C6675")
LIGHT = colors.HexColor("#F3F7FC")
BORDER = colors.HexColor("#DCE4EF")
WHITE = colors.white

PAGE_W, PAGE_H = A4
MARGIN = 36
CONTENT_W = PAGE_W - 2 * MARGIN

_FONT_READY = False

# Emoji and symbol blocks used by the interface.
_EMOJI_TOKEN = re.compile(
    "([\u2139\U0001F000-\U0001FAFF\u2190-\u21FF\u2300-\u23FF"
    "\u25A0-\u27BF\u2B00-\u2BFF])"
)
_CHAR_MAP = {
    "\ufe0f": "", "\u200d": "", "\u2501": "-", "\u25ac": "-",
    "\u00b7": "|", "\u2014": "-", "\u2013": "-", "\u2026": "...",
    "\u2022": "*", "\u2264": "<=", "\u2265": ">=", "\u00a0": " ",
}

# A missing icon is replaced with a supported icon of the same meaning, or
# omitted while its text label stays readable.  It never becomes a broken box
# or a stray dash.
_EMOJI_FALLBACK = {
    "\U0001f4e4": "\U0001f4e5",  # outbox tray -> inbox tray
    "\u21a9": "\u2b05",          # back arrow -> left arrow
    "\u2b06": "\U0001f680",       # up arrow -> rocket
    "\U0001f4d7": "\U0001f4ca",  # green book -> bar chart
    "\U0001f4bb": "\U0001f5a5",  # laptop -> desktop computer
    "\U0001f9e9": "\U0001f9f0",  # puzzle piece -> toolbox
    "\U0001f4c9": "\U0001f4ca",  # decreasing chart -> bar chart
    "\U0001f5d3": "\U0001f4c5",  # spiral calendar -> calendar
    "\u2709": "\U0001f4e7",       # envelope -> email
    "\u2757": "\u26a0",          # exclamation -> warning
    "\U0001f3c1": "\U0001f680",  # finish flag -> rocket
    "\u25c6": "\U0001f4cc",      # diamond -> pin
    "\U0001f50e": "\U0001f50d",  # right magnifying glass -> left magnifying glass
    "\U0001f50f": "\U0001f510",  # lock with pen -> closed lock
}


def _register_font():
    """Register the bundled emoji font once."""
    global _FONT_READY
    if _FONT_READY:
        return
    path = os.path.join(FONT_DIR, "NotoEmoji-Subset.ttf")
    if os.path.exists(path):
        try:
            pdfmetrics.registerFont(TTFont(EMOJI_FONT, path))
        except Exception:
            pass
    _FONT_READY = True


def _emoji_face():
    try:
        return pdfmetrics.getFont(EMOJI_FONT).face
    except Exception:
        return None


def _supports(ch):
    face = _emoji_face()
    if face is None:
        return False
    return ord(ch) in getattr(face, "charToGlyph", {})


def _fallback_glyph(ch):
    """Return a supported glyph for an emoji, or an empty string."""
    if _supports(ch):
        return ch
    fallback = _EMOJI_FALLBACK.get(ch, "")
    if fallback and _supports(fallback):
        return fallback
    return ""


def _clean(text):
    text = str(text or "").translate({ord(k): v for k, v in _CHAR_MAP.items()})
    out = []
    for ch in text:
        if ch.isascii():
            out.append(ch)
        else:
            out.append("-")
    return "".join(out)


def _fit_text(text, font, size, max_width):
    """Fit a single-line canvas string into max_width with an ellipsis."""
    safe = _clean(text)
    if pdfmetrics.stringWidth(safe, font, size) <= max_width:
        return safe
    lo, hi = 0, len(safe)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if pdfmetrics.stringWidth(safe[:mid] + "...", font, size) <= max_width:
            lo = mid
        else:
            hi = mid - 1
    return safe[:lo] + "..."


def _rich(text, emoji_size=None):
    """Escape report text and render real emoji from the bundled subset font."""
    translated = str(text).translate({ord(k): v for k, v in _CHAR_MAP.items()})
    parts = []
    for chunk in _EMOJI_TOKEN.split(translated):
        if not chunk:
            continue
        if _EMOJI_TOKEN.fullmatch(chunk):
            glyph = _fallback_glyph(chunk)
            if glyph:
                size = f' size="{emoji_size}"' if emoji_size else ""
                parts.append(f'<font name="{EMOJI_FONT}"{size}>{glyph}</font>')
            continue
        parts.append(escape(_clean(chunk)))
    return "".join(parts)


def _value_text(value):
    if value is None:
        return "-"
    if isinstance(value, (list, tuple, set)):
        text = ", ".join(str(v) for v in value if str(v).strip())
        return text or "-"
    if isinstance(value, dict):
        text = ", ".join(f"{k}: {v}" for k, v in value.items() if str(v).strip())
        return text or "-"
    text = str(value).strip()
    return text or "-"


_URL_RE = re.compile(r"^https?://[^\s]+$")
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]+\.[A-Za-z]{2,}(/\S*)?$")


def _link(value):
    """Return (label, href) when a value can be opened, else None."""
    text = _value_text(value)
    if _URL_RE.match(text):
        return text, text
    if _DOMAIN_RE.match(text):
        return text, "https://" + text
    return None


def _value_para(value, style, color=None):
    link = _link(value)
    if link:
        label, href = link
        return Paragraph(f'<a href="{escape(href)}" color="#1E5AA8"><u>{escape(label)}</u></a>', style)
    markup = _rich(_value_text(value))
    if color:
        markup = f'<font color="{color}">{markup}</font>'
    return Paragraph(markup, style)


def _styles():
    return {
        "brand": ParagraphStyle("brand", fontName="Helvetica-Bold", fontSize=17,
                                leading=20, textColor=WHITE),
        "title": ParagraphStyle("title", fontName="Helvetica-Bold", fontSize=15,
                                leading=18, textColor=NAVY),
        "section": ParagraphStyle("section", fontName="Helvetica-Bold", fontSize=11.5,
                                  leading=14, textColor=NAVY),
        "section_head": ParagraphStyle("section_head", fontName="Helvetica-Bold", fontSize=10.5,
                                       leading=13, textColor=WHITE),
        "band": ParagraphStyle("band", fontName="Helvetica-Bold", fontSize=10.5,
                               leading=13, textColor=WHITE),
        "label": ParagraphStyle("label", fontName="Helvetica-Bold", fontSize=7.6,
                                leading=10, textColor=GRAY),
        "value": ParagraphStyle("value", fontName="Helvetica", fontSize=8.8,
                                leading=11.4, textColor=colors.HexColor("#1B2430")),
        "note": ParagraphStyle("note", fontName="Helvetica-Oblique", fontSize=8,
                               leading=11, textColor=GRAY),
        "stat_value": ParagraphStyle("stat_value", fontName="Helvetica-Bold", fontSize=9.5,
                                     leading=12, textColor=NAVY),
        "stat_label": ParagraphStyle("stat_label", fontName="Helvetica-Bold", fontSize=6.6,
                                     leading=9, textColor=GRAY),
        "table": ParagraphStyle("table", fontName="Helvetica", fontSize=7.4,
                                leading=9.4, textColor=colors.HexColor("#1B2430")),
        "table_head": ParagraphStyle("table_head", fontName="Helvetica-Bold", fontSize=7.2,
                                     leading=9, textColor=NAVY),
    }


def _header(canvas, doc):
    """Draw the brand band on every page."""
    canvas.saveState()
    first = doc.page == 1
    band = 104 if first else 56
    canvas.setFillColor(NAVY)
    canvas.rect(0, PAGE_H - band, PAGE_W, band, stroke=0, fill=1)
    canvas.setFillColor(TEAL)
    canvas.rect(0, PAGE_H - band - 3, PAGE_W, 3, stroke=0, fill=1)
    _draw_rich(canvas, MARGIN, PAGE_H - 34, "⚡ " + BRAND,
               "Helvetica-Bold", 17 if first else 12.5, WHITE)
    meta = getattr(doc, "deizzen_meta", {})
    if first:
        _draw_rich(canvas, MARGIN, PAGE_H - 54, meta.get("report_title", "HOST INTELLIGENCE REPORT"),
                   "Helvetica-Bold", 10.5, colors.HexColor("#8FD3D3"))
        canvas.setFont("Helvetica", 8.4)
        canvas.setFillColor(colors.HexColor("#BECBDB"))
        pill_w = 74
        pill_x = PAGE_W - MARGIN - pill_w
        target_width = pill_x - MARGIN - 14
        canvas.drawString(
            MARGIN, PAGE_H - 72,
            _fit_text("TARGET  " + str(meta.get("target", "-")),
                      "Helvetica", 8.4, target_width),
        )
        observed = "OBSERVED  " + str(meta.get("timestamp", "-"))
        if meta.get("reference"):
            observed += "  |  REF  " + str(meta.get("reference"))
        canvas.drawString(
            MARGIN, PAGE_H - 84,
            _fit_text(observed, "Helvetica", 8.4, PAGE_W - 2 * MARGIN),
        )
        # Status pill on the right.
        live = meta.get("state") == "LIVE"
        label = f"{'🟢' if live else '🔴'} {meta.get('state', 'DEAD')}"
        pill_y = PAGE_H - 82
        canvas.setFillColor(GREEN if live else RED)
        canvas.roundRect(pill_x, pill_y, pill_w, 18, 9, stroke=0, fill=1)
        _draw_rich(canvas, pill_x + 12, pill_y + 5.5, label, "Helvetica-Bold", 8.6, WHITE)
    else:
        canvas.setFont("Helvetica", 8.4)
        canvas.setFillColor(colors.HexColor("#BECBDB"))
        canvas.drawRightString(
            PAGE_W - MARGIN, PAGE_H - 32,
            _fit_text(
                str(meta.get("target", "-")) + "  |  " + str(meta.get("state", "DEAD")),
                "Helvetica", 8.4, PAGE_W - 2 * MARGIN - 190,
            ),
        )
    # Footer
    canvas.setStrokeColor(BORDER)
    canvas.setLineWidth(0.6)
    canvas.line(MARGIN, 38, PAGE_W - MARGIN, 38)
    _draw_rich(canvas, MARGIN, 27, "⚡ POWERED BY DEIZZEN 001", "Helvetica", 7.6, GRAY)
    canvas.setFont("Helvetica", 7.2)
    canvas.setFillColor(GRAY)
    canvas.drawString(
        MARGIN, 17,
        _fit_text(
            "Prepared by: %s  |  Contact phone: %s  |  Telegram: %s  |  WhatsApp: %s (%s)"
            % (PREPARED_BY, CONTACT_PHONE, TELEGRAM_USERNAME, WHATSAPP, WHATSAPP_USERNAME),
            "Helvetica", 7.2, PAGE_W - 2 * MARGIN - 55,
        ),
    )
    canvas.setFont("Helvetica", 7.6)
    canvas.drawRightString(PAGE_W - MARGIN, 27, f"Page {doc.page}")
    canvas.restoreState()


def _draw_rich(canvas, x, y, text, font="Helvetica", size=9, color=NAVY):
    """Draw text that mixes normal characters and real emoji glyphs."""
    canvas.setFillColor(color)
    translated = str(text).translate({ord(k): v for k, v in _CHAR_MAP.items()})
    for chunk in _EMOJI_TOKEN.split(translated):
        if not chunk:
            continue
        if _EMOJI_TOKEN.fullmatch(chunk):
            glyph = _fallback_glyph(chunk)
            if glyph:
                canvas.setFont(EMOJI_FONT, size)
                canvas.drawString(x, y, glyph)
                x += pdfmetrics.stringWidth(glyph, EMOJI_FONT, size)
            continue
        safe = _clean(chunk)
        canvas.setFont(font, size)
        canvas.drawString(x, y, safe)
        x += pdfmetrics.stringWidth(safe, font, size)
    return x


def _section(title, rows, accent, styles):
    """A coloured section card with label / value rows.

    The heading is the first table row, so a page break repeats it above the
    rows that continue on the next page.
    """
    if not rows:
        return []
    data = [[Paragraph(_rich(title), styles["section_head"]), ""]]
    for row in rows:
        label, value = row[0], row[1]
        color = row[2] if len(row) > 2 else None
        data.append([
            Paragraph(_rich(str(label).upper()), styles["label"]),
            _value_para(value, styles["value"], color),
        ])
    body = Table(
        data,
        colWidths=[CONTENT_W * 0.28, CONTENT_W * 0.72],
        repeatRows=1,
    )
    style = [
        ("SPAN", (0, 0), (-1, 0)),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("BACKGROUND", (0, 0), (-1, 0), accent),
        ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
        ("TOPPADDING", (0, 0), (-1, 0), 6),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
        ("TEXTCOLOR", (0, 1), (0, -1), GRAY),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#E8EEF6")),
    ]
    for index in range(1, len(data)):
        if index % 2 == 0:
            style.append(("BACKGROUND", (0, index), (-1, index), colors.HexColor("#F7FAFD")))
    body.setStyle(TableStyle(style))
    # Start a new page only when the section head would be left alone.
    return [CondPageBreak(96), body, Spacer(1, 12)]


def _stats(scan, styles):
    """Four headline values at the top of the report."""
    http = scan.get("http") or {}
    dns = scan.get("dns") or {}
    state = _state(scan)
    addresses = _addresses(dns) or ([scan.get("ip")] if scan.get("ip") else [])
    code = http.get("https_status")
    if code is None:
        code = http.get("http_status")
    response = http.get("response_time_ms")
    cells = [
        ("STATUS", f"{'🟢' if state == 'LIVE' else '🔴'} {state}"),
        ("IP ADDRESS", _short_addresses(addresses)),
        ("HTTP", str(code) if code is not None else "-"),
        ("RESPONSE", f"{response} ms" if response is not None else "-"),
    ]
    data = [[Paragraph(_rich(value, emoji_size=11), styles["stat_value"]) for _, value in cells],
            [Paragraph(escape(label), styles["stat_label"]) for label, _ in cells]]
    table = Table(data, colWidths=[CONTENT_W / 4] * 4)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#E8EEF6")),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, 0), 7),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 0),
        ("TOPPADDING", (0, 1), (-1, 1), 1),
    ]))
    return [table, Spacer(1, 10)]


def _short_addresses(addresses):
    """The first address and a count, so a long IPv6 never wraps mid-address."""
    if not addresses:
        return "-"
    if len(addresses) == 1:
        return str(addresses[0])
    return f"{addresses[0]} +{len(addresses) - 1}"


def _addresses(dns):
    out = []
    for rtype in ("A", "AAAA"):
        out.extend((dns.get(rtype) or {}).get("values") or [])
    return out


def _state(scan):
    http = scan.get("http") or {}
    dns = scan.get("dns") or {}
    if (scan.get("status") or "").upper() in ("CANCELLED", "ERROR", "FAILED"):
        return "DEAD"
    if http.get("http_status") is not None or http.get("https_status") is not None:
        return "LIVE"
    if _addresses(dns) or scan.get("ip"):
        return "LIVE"
    return "DEAD"


def _report_information(scan, styles, owner=None, scan_type=None,
                        reference=None):
    """Document identity, branding and the real report owner."""
    rows = [
        ("Brand", BRAND),
        ("Prepared by", PREPARED_BY),
        ("Report owner", owner_label(owner) if owner is not None else "Account not available"),
        ("Scan type", scan_type or (scan or {}).get("scan_type") or "Host Scanner"),
        ("Reference", reference or (scan or {}).get("job_id") or "-"),
        ("Contact phone", CONTACT_PHONE),
        ("Telegram", TELEGRAM_USERNAME),
        ("WhatsApp", "%s (%s)" % (WHATSAPP, WHATSAPP_USERNAME)),
    ]
    return _section("🧾 REPORT INFORMATION", rows, TEAL, styles)


def _compact_registry_table(scan, styles, job_id=None):
    """Compact, readable primary registry: one host row, eight concise columns."""
    try:
        from reports.csv_report import host_registry_row
        row = host_registry_row(scan, 1, job_id=job_id)
    except Exception:
        return []
    headers = ["No.", "Host", "IP", "HTTP", "Server", "System", "CDN", "Date"]
    values = [row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[8]]
    data = [[Paragraph(_rich(text), styles["table_head"]) for text in headers]]
    data.append([
        Paragraph(_rich(str(value)), styles["table"]) for value in values
    ])
    widths = [24, 110, 82, 54, 72, 62, 55, 64]
    table = Table(data, colWidths=widths, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), LIGHT),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#E8EEF6")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    return [table, Spacer(1, 10)]


def _executive_summary(scan, styles, job_id=None):
    scan = scan or {}
    target = scan.get("host") or scan.get("target") or "-"
    rows = [
        ("Target", target),
        ("Scan reference", job_id or scan.get("job_id") or "-"),
        ("Scan status", scan.get("status") or "Not Recorded"),
        ("Scan time", scan.get("timestamp") or scan.get("started_at") or "-"),
    ]
    story = _section("📊 EXECUTIVE SUMMARY", rows, TEAL, styles)
    story.extend(_stats(scan, styles))
    story.extend(_compact_registry_table(scan, styles, job_id=job_id))
    return story


def _final_classification(scan, styles):
    """Final shared classification and conclusion at the end of findings."""
    http = scan.get("http") or {}
    try:
        from bot.handlers.scan_nav import host_classification
        classification = host_classification(scan)
    except Exception:
        classification = scan.get("classification") or scan.get("status") or "INCONCLUSIVE"
    result = scan.get("status") or scan.get("result") or classification
    https = http.get("https_status")
    http_code = http.get("http_status")
    evidence = []
    if https is not None:
        evidence.append(f"HTTPS {https}")
    if http_code is not None:
        evidence.append(f"HTTP {http_code}")
    conclusion = (
        "The host is reachable and classified from observed scan evidence."
        if classification and "WORKING" in str(classification).upper()
        else "The classification follows the recorded HTTP, DNS and scanner evidence."
    )
    rows = [
        ("Classification", classification),
        ("Scan result", result),
        ("Observed HTTP evidence", ", ".join(evidence) or "Not tested"),
        ("Conclusion", conclusion),
    ]
    return _section("📊 FINAL CLASSIFICATION & CONCLUSION", rows, GREEN, styles)


def _story(scan, styles, owner=None, scan_type=None, reference=None):
    """Build the PDF from the same sections as the Telegram Full Report.

    Findings come first; Report Information is always at the end.
    """
    from bot.ui.host_report import section_definitions

    scan = scan or {}
    story = []
    sections = {
        item["key"]: item for item in section_definitions(scan, full=True)
        if item["available"]
    }
    # Required report order: executive summary, host identity, IP/DNS,
    # HTTP/HTTPS, redirect, hosting, TLS/WebSocket, security, subdomain
    # discovery, diagnostics, final classification, report information.
    ordered_keys = [
        "summary", "dns", "http", "redirect", "ip", "tech", "cdn",
        "tls", "ports", "security", "related", "dnssec", "perf",
        "response", "hotspot",
    ]
    story.extend(_executive_summary(scan, styles, job_id=reference))
    section_number = 0
    for key in ordered_keys:
        section = sections.get(key)
        if not section:
            continue
        section_number += 1
        rows = []
        for kind, label, value in section.get("rows") or []:
            if kind == "field" and value not in (None, "", [], {}):
                rows.append((str(label), value))
            elif kind == "bullet" and value not in (None, "", [], {}):
                rows.append(("•", value))
            elif kind == "note" and value not in (None, "", [], {}):
                rows.append(("Note", value))
        story.extend(_section(
            f"{section['emoji']} {section_number}. {section['title']}",
            rows,
            BLUE if section_number % 2 else TEAL,
            styles,
        ))
    errors = [
        str(error) for error in
        list(scan.get("errors") or []) + list((scan.get("http") or {}).get("errors") or [])
        if str(error).strip()
    ]
    if errors:
        story.extend(_section(
            "⚠️ WARNINGS",
            [(f"Note {i + 1}", error[:220]) for i, error in enumerate(errors[:5])],
            AMBER, styles,
        ))
    story.extend(_final_classification(scan, styles))
    story.extend(_report_information(
        scan, styles, owner=owner, scan_type=scan_type, reference=reference,
    ))
    story.append(Spacer(1, 4))
    story.append(Paragraph(_rich("👑 Project Owner: Deizzen"), styles["note"]))
    story.append(Paragraph(_rich("🛠️ Developed by: Team Deizzen"), styles["note"]))
    story.append(Paragraph(_rich(_registry.get("brand.signature", "⚡") + " POWERED BY DEIZZEN 001"), styles["note"]))
    return story


def host_scan_pdf(scan, job_id=None, title="DEIZZEN HOSTINTEL", owner=None,
                  scan_type="Host Scanner"):
    """Build the host intelligence PDF and return the bytes."""
    _register_font()
    styles = _styles()
    scan = scan or {}
    buf = io.BytesIO()
    doc = BaseDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=124,
        bottomMargin=52,
        title=_clean(title) + (f" {job_id}" if job_id else ""),
        author="Team Deizzen",
        subject="Host Intelligence Report",
        pageCompression=0,
    )
    doc.deizzen_meta = {
        "report_title": "HOST INTELLIGENCE REPORT",
        "target": scan.get("host") or scan.get("target") or "-",
        "timestamp": scan.get("timestamp") or scan.get("started_at") or "-",
        "reference": scan.get("job_id"),
        "state": _state(scan),
    }
    first_frame = Frame(
        doc.leftMargin, doc.bottomMargin, doc.width, PAGE_H - 124 - doc.bottomMargin,
        id="first", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0,
    )
    later_frame = Frame(
        doc.leftMargin, doc.bottomMargin, doc.width, PAGE_H - 75 - doc.bottomMargin,
        id="later", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0,
    )
    doc.addPageTemplates([
        PageTemplate(id="first", frames=[first_frame], onPage=_header),
        PageTemplate(id="later", frames=[later_frame], onPage=_header),
    ])
    story = [NextPageTemplate("later")]
    story.extend(_story(scan, styles, owner=owner, scan_type=scan_type,
                        reference=job_id))
    doc.build(story)
    return buf.getvalue()


def _band(title, styles, accent=NAVY):
    """A clean full-width section band with a coloured accent bar."""
    table = Table(
        [[Paragraph(_rich(title), styles["band"])]],
        colWidths=[CONTENT_W],
    )
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), accent),
        ("LINEBEFORE", (0, 0), (0, -1), 5, TEAL),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    return [CondPageBreak(80), table, Spacer(1, 7)]


def _field_table(rows, styles):
    """Two-column label/value table with wrapped text and zebra rows."""
    if not rows:
        return []
    data = [[
        Paragraph("FIELD", styles["table_head"]),
        Paragraph("VALUE", styles["table_head"]),
    ]]
    for label, value in rows:
        data.append([
            Paragraph(_rich(str(label).upper()), styles["label"]),
            Paragraph(_rich(value), styles["value"]),
        ])
    table = Table(data, colWidths=[CONTENT_W * 0.27, CONTENT_W * 0.73], repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), LIGHT),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#E8EEF6")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("TEXTCOLOR", (0, 1), (0, -1), GRAY),
    ]
    for index in range(1, len(data)):
        if index % 2 == 0:
            style.append(("BACKGROUND", (0, index), (-1, index), colors.HexColor("#F7FAFD")))
    table.setStyle(TableStyle(style))
    return [table, Spacer(1, 8)]


def _text_story(text, styles):
    """Arrange a plain report into professional PDF headings and tables."""
    from bot.ui import design

    story = []
    fields = []
    section_number = 0
    accents = (NAVY, BLUE, TEAL)

    def flush():
        if fields:
            story.extend(_field_table(list(fields), styles))
            fields.clear()

    for raw in str(text or "").splitlines():
        line = design.unstyle(raw).replace("**", "").strip()
        if not line:
            flush()
            story.append(Spacer(1, 3))
            continue
        if set(line.replace(" ", "")) <= set("-=_"):
            continue
        if line.startswith("··") or line.startswith("..") or line.startswith("Note:"):
            flush()
            if line.startswith(("··", "..")):
                note = line[2:].strip()
            else:
                note = line[5:].strip()
            story.append(Paragraph(_rich(note), styles["note"]))
            continue
        if line.startswith("- ") or line.startswith("* "):
            flush()
            story.append(Paragraph("&bull; " + _rich(line[2:].strip()), styles["value"]))
            continue
        letters = [ch for ch in line if ch.isalpha()]
        is_heading = (
            len(line) <= 90
            and ":" not in line
            and len(letters) >= 3
            and all(not ch.islower() for ch in letters)
        )
        if is_heading:
            flush()
            heading = line
            if "DEIZZEN HOSTINTEL" in heading and len(heading) <= 48:
                # The running page header already carries the brand.
                continue
            section_number += 1
            accent = accents[(section_number - 1) % len(accents)]
            story.extend(_band(heading, styles, accent))
            continue
        if ":" in line:
            label, value = line.split(":", 1)
            label = label.strip()
            if 0 < len(label) <= 48 and value.strip():
                fields.append((label, value.strip()))
                continue
        flush()
        story.append(Paragraph(_rich(line), styles["value"]))
    flush()
    return story


def text_report_pdf(title, text, target="-", reference=None, owner=None,
                    scan_type=None):
    """Build an emoji-capable PDF from a composed report."""
    _register_font()
    styles = _styles()
    buf = io.BytesIO()
    doc = BaseDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=124,
        bottomMargin=52,
        title=_clean(title) + (f" {reference}" if reference else ""),
        author="Team Deizzen",
        subject="Host Intelligence Report",
        pageCompression=0,
    )
    doc.deizzen_meta = {
        "report_title": str(title).upper(),
        "target": target or "-",
        "timestamp": "-",
        "reference": reference,
        "state": "LIVE",
    }
    first_frame = Frame(
        doc.leftMargin, doc.bottomMargin, doc.width, PAGE_H - 124 - doc.bottomMargin,
        id="first", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0,
    )
    later_frame = Frame(
        doc.leftMargin, doc.bottomMargin, doc.width, PAGE_H - 75 - doc.bottomMargin,
        id="later", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0,
    )
    doc.addPageTemplates([
        PageTemplate(id="first", frames=[first_frame], onPage=_header),
        PageTemplate(id="later", frames=[later_frame], onPage=_header),
    ])
    story = [NextPageTemplate("later")]
    # Remove any pre-rendered footer lines so the report information and the
    # single final branding footer stay at the end of the PDF.
    kept = []
    raw_lines = str(text or "").splitlines()
    while raw_lines:
        tail = raw_lines[-1].strip()
        upper = tail.upper()
        if (
            not tail
            or not any(ch.isalnum() for ch in tail)
            or "POWERED BY DEIZZEN" in upper
            or "PROJECT OWNER" in upper
            or "DEVELOPED BY" in upper
        ):
            raw_lines.pop()
            continue
        break
    kept = raw_lines
    story.extend(_text_story("\n".join(kept), styles))
    story.extend(_report_information(
        {"job_id": reference}, styles, owner=owner,
        scan_type=scan_type or title, reference=reference,
    ))
    story.append(Spacer(1, 8))
    story.append(Paragraph(_rich("👑 Project Owner: Deizzen"), styles["note"]))
    story.append(Paragraph(_rich("🛠️ Developed by: Team Deizzen"), styles["note"]))
    story.append(Paragraph(_rich(_registry.get("brand.signature", "⚡") + " POWERED BY DEIZZEN 001"), styles["note"]))
    doc.build(story)
    return buf.getvalue()


def discovery_pdf(payload, text=None, owner=None):
    """Build the discovery report PDF with the same emoji font as host scans."""
    from bot.ui.discovery_view import full_report

    payload = payload if isinstance(payload, dict) else {}
    result = payload.get("discovery") or {}
    target = result.get("domain") or payload.get("domain") or "-"
    text = text or full_report(payload)
    return text_report_pdf(
        "SUBDOMAIN DISCOVERY REPORT", text,
        target=target, reference=payload.get("job_id"), owner=owner,
        scan_type="Subdomain Discovery",
    )
