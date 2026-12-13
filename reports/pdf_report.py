"""Modern PDF dashboard for DEIZZEN HOSTINTEL intelligence reports.

The report is built from the scan result itself, not from the plain-text
export.  It uses colour, clear sections, clickable links and real emoji glyphs
from an embedded Noto Emoji subset, so no default-font squares appear.
"""
import io
import os
import re
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Frame,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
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
    "([\U0001F000-\U0001FAFF\u2190-\u21FF\u2300-\u23FF"
    "\u25A0-\u27BF\u2B00-\u2BFF])"
)
_CHAR_MAP = {
    "\ufe0f": "", "\u200d": "", "\u2501": "-", "\u25ac": "-",
    "\u00b7": "|", "\u2014": "-", "\u2013": "-", "\u2026": "...",
    "\u2022": "*", "\u2264": "<=", "\u2265": ">=", "\u00a0": " ",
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


def _clean(text):
    text = str(text).translate({ord(k): v for k, v in _CHAR_MAP.items()})
    out = []
    for ch in text:
        if ch.isascii():
            out.append(ch)
        else:
            out.append("-")
    return "".join(out)


def _rich(text, emoji_size=None):
    """Escape text for ReportLab markup and wrap emoji in the emoji font."""
    parts = []
    for chunk in _EMOJI_TOKEN.split(str(text)):
        if not chunk:
            continue
        if _EMOJI_TOKEN.fullmatch(chunk) and _supports(chunk[0]):
            size = f' size="{emoji_size}"' if emoji_size else ""
            parts.append(f'<font name="{EMOJI_FONT}"{size}>{chunk}</font>')
        else:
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
        "title": ParagraphStyle("title", fontName="Helvetica-Bold", fontSize=11,
                                leading=14, textColor=colors.HexColor("#9FD9D9")),
        "section": ParagraphStyle("section", fontName="Helvetica-Bold", fontSize=11.5,
                                  leading=14, textColor=NAVY),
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
    _draw_rich(canvas, MARGIN, PAGE_H - 34, "⚡ DEIZZEN HOSTINTEL",
               "Helvetica-Bold", 17 if first else 12.5, WHITE)
    meta = getattr(doc, "deizzen_meta", {})
    if first:
        _draw_rich(canvas, MARGIN, PAGE_H - 54, "HOST INTELLIGENCE REPORT",
                   "Helvetica-Bold", 10.5, colors.HexColor("#8FD3D3"))
        canvas.setFont("Helvetica", 8.4)
        canvas.setFillColor(colors.HexColor("#BECBDB"))
        canvas.drawString(MARGIN, PAGE_H - 72, "TARGET  " + _clean(meta.get("target", "-")))
        canvas.drawString(MARGIN, PAGE_H - 84, "OBSERVED  " + _clean(meta.get("timestamp", "-")))
        # Status pill on the right.
        live = meta.get("state") == "LIVE"
        label = f"{'🟢' if live else '🔴'} {meta.get('state', 'DEAD')}"
        pill_w = 74
        pill_x = PAGE_W - MARGIN - pill_w
        pill_y = PAGE_H - 82
        canvas.setFillColor(GREEN if live else RED)
        canvas.roundRect(pill_x, pill_y, pill_w, 18, 9, stroke=0, fill=1)
        _draw_rich(canvas, pill_x + 12, pill_y + 5.5, label, "Helvetica-Bold", 8.6, WHITE)
    else:
        canvas.setFont("Helvetica", 8.4)
        canvas.setFillColor(colors.HexColor("#BECBDB"))
        canvas.drawRightString(
            PAGE_W - MARGIN, PAGE_H - 32,
            _clean(meta.get("target", "-")) + "  |  " + meta.get("state", "DEAD"),
        )
    # Footer
    canvas.setStrokeColor(BORDER)
    canvas.setLineWidth(0.6)
    canvas.line(MARGIN, 38, PAGE_W - MARGIN, 38)
    _draw_rich(canvas, MARGIN, 26, "⚡ POWERED BY DEIZZEN 001", "Helvetica", 7.6, GRAY)
    canvas.setFont("Helvetica", 7.6)
    canvas.setFillColor(GRAY)
    canvas.drawRightString(PAGE_W - MARGIN, 26, f"Page {doc.page}")
    canvas.restoreState()


def _draw_rich(canvas, x, y, text, font="Helvetica", size=9, color=NAVY):
    """Draw a string that mixes normal characters and emoji."""
    canvas.setFillColor(color)
    for chunk in _EMOJI_TOKEN.split(str(text)):
        if not chunk:
            continue
        if _EMOJI_TOKEN.fullmatch(chunk) and _supports(chunk[0]):
            canvas.setFont(EMOJI_FONT, size)
            canvas.drawString(x, y, chunk)
            x += pdfmetrics.stringWidth(chunk, EMOJI_FONT, size)
        else:
            safe = _clean(chunk)
            canvas.setFont(font, size)
            canvas.drawString(x, y, safe)
            x += pdfmetrics.stringWidth(safe, font, size)


def _section(title, rows, accent, styles):
    """A coloured section card with label / value rows.

    The heading is the first table row, so a page break repeats it above the
    rows that continue on the next page.
    """
    if not rows:
        return []
    data = [[Paragraph(_rich(title, emoji_size=14), styles["section"]), ""]]
    for row in rows:
        label, value = row[0], row[1]
        color = row[2] if len(row) > 2 else None
        data.append([
            Paragraph(_rich(str(label).upper(), emoji_size=9), styles["label"]),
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
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("BACKGROUND", (0, 0), (-1, 0), LIGHT),
        ("LINEBEFORE", (0, 0), (0, -1), 4, accent),
        ("TOPPADDING", (0, 0), (-1, 0), 5),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 5),
        ("TEXTCOLOR", (0, 1), (0, -1), GRAY),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
        ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#FAFCFF")),
    ]
    for index in range(1, len(data) - 1):
        style.append(("LINEBELOW", (0, index), (-1, index), 0.4, colors.HexColor("#E8EEF6")))
    body.setStyle(TableStyle(style))
    # Start a new page only when the section head would be left alone.
    return [CondPageBreak(96), body, Spacer(1, 10)]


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


_TONE_COLOR = {"ok": "#12A150", "warn": "#B77900", "bad": "#D93F3F", "unknown": "#5C6675"}


def _coverage_rows(scan):
    """Coverage with real discoveries, never a bare status word."""
    from intelligence.coverage import coverage_rows
    return [
        (f"{row['icon']} {row['label']}", row["value"], _TONE_COLOR.get(row["tone"], "#5C6675"))
        for row in coverage_rows(scan)
    ]


def _story(scan, styles):
    from intelligence.ip_intelligence.ip_intel import (
        format_country, format_hosting, split_asn,
    )
    http = scan.get("http") or {}
    dns = scan.get("dns") or {}
    ipi = scan.get("ip_intel") or {}
    cdn = scan.get("cdn") or {}
    tech = scan.get("server_tech") or {}
    story = []
    story.extend(_stats(scan, styles))

    reverse_dns = ipi.get("reverse_dns") or scan.get("reverse_dns")
    if not reverse_dns and scan.get("ip"):
        error = str(scan.get("reverse_dns_error") or ipi.get("reverse_dns_error") or "").upper()
        reverse_dns = "Reverse lookup unavailable" if "FAILED" in error else "No PTR record found"
    asn, asn_org = split_asn(ipi.get("asn"))
    network = [
        ("IPv4", (dns.get("A") or {}).get("values")),
        ("IPv6", (dns.get("AAAA") or {}).get("values")),
        ("Reverse DNS", reverse_dns),
        ("Hosting provider", format_hosting(ipi)),
        ("Organization", ipi.get("org") or asn_org),
        ("ASN", asn),
        ("Country", format_country(ipi.get("country"))),
        ("CDN / proxy", _title_or_none(cdn.get("provider"))),
        ("HTTP status", http.get("http_status")),
        ("HTTPS status", http.get("https_status")),
        ("HTTP to HTTPS", "YES" if http.get("http_to_https_redirect") else "NO"),
        ("TLS version", scan.get("tls_version")),
        ("Certificate", scan.get("certificate_status")),
        ("Certificate expires", scan.get("cert_not_after")),
        ("Certificate days left", scan.get("cert_remaining_days")),
        ("SNI hostname", scan.get("sni")),
    ]
    story.extend(_section("🌐 NETWORK INTELLIGENCE", network, BLUE, styles))

    technology = [
        ("Server", http.get("server_header")),
        ("Final URL", http.get("final_url")),
        ("Technologies", tech.get("technologies") or "None detected"),
        ("Evidence", tech.get("evidence")),
        ("Confidence", tech.get("confidence")),
        ("OS indicator", scan.get("os_indicator")),
    ]
    story.extend(_section("🧠 TECHNOLOGY INTELLIGENCE", technology, TEAL, styles))

    dns_rows = []
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"):
        record = dns.get(rtype) or {}
        values = record.get("values")
        if not values:
            continue
        text = ", ".join(str(v) for v in values)
        if record.get("ttl") is not None:
            text += f"  (TTL {record['ttl']})"
        dns_rows.append((rtype, text))
    story.extend(_section("📡 DNS INTELLIGENCE", dns_rows, BLUE, styles))

    subdomains = scan.get("subdomains")
    if isinstance(subdomains, dict):
        working = subdomains.get("confirmed") or []
        checked = len(subdomains.get("candidates") or [])
        sub_rows = [("Working", ", ".join(working) if working else f"None verified ({checked} checked)")]
        if subdomains.get("error"):
            sub_rows.append(("Discovery", str(subdomains.get("error"))[:180]))
        story.extend(_section("🌐 VERIFIED SUBDOMAINS", sub_rows, BLUE, styles))

    finding = scan.get("isp_ledger") or {}
    if finding.get("verified"):
        from intelligence.redirect_intel.redirect_intel import count_redirects, sanitize_url
        finding_rows = [
            ("Status", "VERIFIED · HTTP 200"),
            ("Service host", finding.get("host")),
            ("Final URL", sanitize_url(finding.get("final_url"))),
            ("Redirect hops", count_redirects(finding.get("redirects"))),
            ("Note", "Special priority candidate, not an ordinary subdomain result."),
        ]
        story.extend(_section("🔎 INVESTIGATION FINDING", finding_rows, AMBER, styles))

    ports = scan.get("ports")
    if isinstance(ports, list) and ports:
        from scanner.port_scanner.port_scanner import summarize_port_results
        summary = summarize_port_results(ports)
        port_rows = [
            ("Tested", summary["tested"]),
            ("Open", ", ".join(str(p) for p in summary["open_ports"]) or "None"),
            ("Identified", summary["identified"]),
        ]
        for row in sorted(ports, key=lambda item: item.get("port", 0)):
            service = row.get("service") or "not identified"
            if row.get("product"):
                service += f" · {row.get('product')} {row.get('version') or ''}".rstrip()
            port_rows.append((f"Port {row.get('port')}", f"{row.get('status')} · {service}"))
        story.extend(_section("🔌 PORT & SERVICE INTELLIGENCE", port_rows, AMBER, styles))

    ip_rows = [
        ("IP address", scan.get("ip")),
        ("Country", format_country(ipi.get("country"))),
        ("Region", ipi.get("region")),
        ("City", ipi.get("city")),
        ("ISP", ipi.get("isp")),
        ("Organization", ipi.get("org") or asn_org),
        ("ASN", asn),
        ("Hosting", format_hosting(ipi)),
        ("Reverse DNS", reverse_dns),
        ("RDAP name", (ipi.get("rdap") or {}).get("name")),
        ("RDAP range", _rdap_range(ipi.get("rdap") or {})),
    ]
    story.extend(_section("📍 IP INTELLIGENCE", ip_rows, TEAL, styles))

    perf = [
        ("Final URL", http.get("final_url")),
        ("Redirect chain", http.get("redirect_chain")),
        ("Redirect result", (http.get("redirect") or {}).get("completion")),
        ("Redirect destination", (http.get("redirect") or {}).get("destination")),
        ("Final status", _status_line((http.get("redirect") or {}).get("final_status"))),
        ("Content type", http.get("content_type")),
        ("Content length", http.get("content_length")),
        ("Response time", _response_time(http.get("response_time_ms"))),
        ("Compression", http.get("compression")),
        ("Timings", _timings(http.get("timings"))),
    ]
    story.extend(_section("🚀 HTTP PERFORMANCE", perf, AMBER, styles))

    server = [
        ("Server header", http.get("server_header")),
        ("Technologies", tech.get("technologies")),
        ("OS indicator", scan.get("os_indicator")),
        ("Supported methods", http.get("supported_methods")),
        ("Page title", http.get("page_title")),
    ]
    story.extend(_section("🖥️ SERVER INFORMATION", server, BLUE, styles))

    hosting = [
        ("CDN / proxy", cdn.get("provider") or "Not detected"),
        ("Origin uncertainty", cdn.get("origin_uncertainty")),
        ("Registry organization", (ipi.get("rdap") or {}).get("org_name")),
        ("Abuse contact", (ipi.get("rdap") or {}).get("abuse_contact")),
        ("Network range", (ipi.get("rdap") or {}).get("cidr")),
    ]
    story.extend(_section("☁️ HOSTING & INFRASTRUCTURE", hosting, TEAL, styles))

    if (
        scan.get("handshake_success") is not None
        or scan.get("tls_version")
        or scan.get("certificate_status")
    ):
        tls_rows = [
            ("Hostname", scan.get("hostname") or scan.get("host")),
            ("SNI", scan.get("sni") or scan.get("hostname")),
            ("Trust", scan.get("trust_status") or scan.get("certificate_status")),
            ("TLS version", scan.get("tls_version")),
            ("Certificate", scan.get("certificate_status")),
            ("Issuer", scan.get("cert_issuer")),
            ("Valid from", scan.get("cert_not_before")),
            ("Expires", scan.get("cert_not_after")),
            ("Days remaining", scan.get("cert_remaining_days")),
        ]
    else:
        tls_rows = [("TLS certificate", "Available with the SNI Analyzer")]
    story.extend(_section("🔒 SSL/TLS SECURITY", tls_rows, GREEN, styles))

    coverage = _coverage_rows(scan)
    if coverage:
        story.extend(_section("📊 INTELLIGENCE COVERAGE", coverage, BLUE, styles))

    errors = [e for e in (scan.get("errors") or []) if str(e).strip()]
    if errors:
        story.extend(_section(
            "⚠️ KEY FINDINGS & WARNINGS",
            [(f"Note {i + 1}", str(e)[:220]) for i, e in enumerate(errors[:6])],
            AMBER, styles,
        ))

    story.append(Spacer(1, 4))
    story.append(Paragraph(_rich("👑 Project Owner: Deizzen"), styles["note"]))
    story.append(Paragraph(_rich("🛠️ Developed by: Team Deizzen"), styles["note"]))
    story.append(Paragraph(_rich("⚡ POWERED BY DEIZZEN 001"), styles["note"]))
    return story


def _title_or_none(value):
    text = str(value or "").strip()
    return text.title() if text else None


def _response_time(value):
    """Response time and its rating, from the shared coverage rules."""
    if value is None:
        return None
    from intelligence.coverage import performance_rating
    rating = performance_rating(value)
    return f"{value} ms · {rating}" if rating else f"{value} ms"


def _status_line(code):
    """An HTTP status with its reason phrase, or None when not observed."""
    if code is None:
        return None
    try:
        number = int(code)
    except (TypeError, ValueError):
        return str(code)
    from http import HTTPStatus
    try:
        return f"{number} {HTTPStatus(number).phrase}"
    except ValueError:
        return str(number)


def _rdap_range(rdap):
    start, end = rdap.get("startAddress"), rdap.get("endAddress")
    if not start and not end:
        return None
    return f"{start or '?'} - {end or '?'}"


def _timings(timings):
    if not isinstance(timings, dict) or not timings:
        return None
    parts = []
    for key, label in (("dns_ms", "DNS"), ("tcp_ms", "TCP"), ("tls_ms", "TLS")):
        if timings.get(key) is not None:
            parts.append(f"{label} {timings[key]} ms")
    return ", ".join(parts) or None


def host_scan_pdf(scan, job_id=None, title="DEIZZEN HOSTINTEL"):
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
        "target": scan.get("host") or scan.get("target") or "-",
        "timestamp": scan.get("timestamp") or scan.get("started_at") or "-",
        "state": _state(scan),
    }
    frame = Frame(
        doc.leftMargin, doc.bottomMargin, doc.width, doc.height,
        id="body", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0,
    )
    doc.addPageTemplates([PageTemplate(id="main", frames=[frame], onPage=_header)])
    doc.build(_story(scan, styles))
    return buf.getvalue()
