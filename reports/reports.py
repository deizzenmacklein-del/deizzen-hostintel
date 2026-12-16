"""Report generation (TXT, PDF, CSV)."""
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
import io
import unicodedata

# The PDF core fonts cover Latin-1 only.  Replace presentation symbols with
# plain words so exported reports never contain broken glyphs or raise.
_PDF_SYMBOLS = {
    "⚡": "*", "🔍": "", "🛰️": "", "🌐": "", "🧭": "", "📊": "", "📡": "",
    "🌍": "", "🖥️": "", "🔐": "", "🔏": "", "🛡️": "", "☁️": "", "🧠": "",
    "📟": "", "📍": "", "🏢": "", "🔌": "", "📜": "", "🧾": "", "⏳": "",
    "🤝": "", "🔎": "", "❔": "?", "🕒": "", "🧪": "", "🟢": "[OK]",
    "🔴": "[FAIL]", "🟡": "[PARTIAL]", "⚪": "[UNKNOWN]", "⚖️": "",
    "📄": "", "📝": "", "🗂️": "", "👤": "", "❓": "?", "📈": "", "🗄️": "",
    "👑": "", "💾": "", "⚙️": "", "🎛️": "", "📦": "", "🚀": "", "🔗": "",
    "👉": "", "👇": "", "🎯": "", "🆔": "", "🛑": "", "🔄": "", "✅": "[OK]",
    "🔀": "", "⛔": "[DENIED]", "━": "-", "▬": "-", "·": "-", "•": "*", "…": "...",
    "—": "-", "–": "-", "≤": "<=", "≥": ">=", "\u00a0": " ",
    "🏛️": "",
    "↪️": "->", "ℹ️": "i", "🍪": "", "🪪": "", "📧": "",
    "🟠": "[FILTERED]", "❌": "[FAIL]",
    "🚪": "", "📅": "", "🔑": "",
    "↪": "->", "ℹ": "i", "⚙": "", "☁": "", "🛡": "", "🖥": "",
    "🏛": "",
    "\ufe0f": "", "\u200d": "",
}


def pdf_safe(text, limit=4096):
    """Return text that the PDF core fonts can draw."""
    out = []
    for ch in str(text or ""):
        if ch in _PDF_SYMBOLS:
            out.append(_PDF_SYMBOLS[ch])
            continue
        code = ord(ch)
        # Mathematical alphanumeric symbols (display headings) -> ASCII.
        if 0x1D400 <= code <= 0x1D7FF:
            try:
                name = unicodedata.name(ch)
            except ValueError:
                continue
            if "CAPITAL" in name:
                out.append(name.rsplit(" ", 1)[-1])
            elif "SMALL" in name:
                out.append(name.rsplit(" ", 1)[-1].lower())
            elif "DIGIT" in name:
                out.append(name.rsplit(" ", 1)[-1])
            continue
        if code < 128 or ch.isascii():
            out.append(ch)
        elif "\u00a0" < ch and code < 256:
            out.append(ch)
        else:
            out.append("?")
    return "".join(out)


def text_to_pdf(title, text):
    from reports.branding import append_branding
    text = append_branding(text, report_type=str(title or "Report"))
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    width, height = letter
    y = height - 50
    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, y, pdf_safe(title, 120))
    y -= 25
    c.setFont("Courier", 9)
    for line in pdf_safe(text).split("\n"):
        if y < 50:
            c.showPage()
            y = height - 50
            c.setFont("Courier", 9)
        # wrap long lines
        if len(line) > 110:
            for i in range(0, len(line), 110):
                c.drawString(50, y, line[i:i+110])
                y -= 12
                if y < 50:
                    c.showPage()
                    y = height - 50
                    c.setFont("Courier", 9)
        else:
            c.drawString(50, y, line)
            y -= 12
    c.save()
    buf.seek(0)
    return buf.read()


def txt_bytes(text):
    return text.encode("utf-8")
