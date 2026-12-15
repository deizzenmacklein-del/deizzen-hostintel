"""DEIZZEN HOSTINTEL design language.

Every user-facing message is composed from these primitives, so the product
speaks with one visual identity.  The functions return **plain text** in a
strict line grammar; ``bot.ui.formatting`` converts that grammar to Telegram
HTML.  Technical values stay plain ASCII and copyable.

Grammar
-------
    ⚡ DEIZZEN HOSTINTEL          signature brand line
    ━━━━━━━━━━━━━━━━━━━━          signature rule
    𝗛𝗢𝗦𝗧 𝗜𝗡𝗧𝗘𝗟𝗟𝗜𝗚𝗘𝗡𝗖𝗘        display heading (major titles only)
    📡 𝗡𝗘𝗧𝗪𝗢𝗥𝗞 𝗜𝗡𝗧𝗘𝗟𝗟𝗜𝗚𝗘𝗡𝗖𝗘    category heading
    TARGET: example.com           field label + value (kept on one line)
    - finding                     bullet
    ·· supporting note            supporting line (italic)
    ⚠️ warning                    attention line

Display headings use mathematical bold sans capitals.  They are used only for
titles and category labels, never for hostnames, IPs, URLs or other values.
"""

BRAND = "⚡ DEIZZEN HOSTINTEL"
SIGNATURE = "⚡ POWERED BY DEIZZEN 001"
OWNER_LINE = "👑 Project Owner: Deizzen"
DEV_LINE = "🛠️ Developed by: Team Deizzen"
RULE = "━━━━━━━━━━━━━━━━━━━━"
ADMIN_RULE = "▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬"
NOTE_PREFIX = "·· "
INDENT = "  "

# One emoji per idea, used in the same way everywhere.  The names match the
# information they mark, not the screen they appear on, so a host is always
# ``🌐`` and a certificate is always ``🔐`` in every submenu and export.
GLYPH = {
    "host": "🌐",
    "target": "🌐",
    "domain": "🔎",
    "dns": "🧭",
    "dnssec": "🛡️",
    "network": "🌐",
    "connection": "🔌",
    "security": "🛡️",
    "tech": "⚙️",
    "server": "🖥️",
    "http": "🌐",
    "request": "📡",
    "status": "📊",
    "ip": "🌍",
    "location": "📍",
    "start": "📍",
    "destination": "🎯",
    "provider": "🏢",
    "redirect": "🔗",
    "hop": "↪️",
    "tls": "🔐",
    "issuer": "🏛️",
    "expiry": "📅",
    "cipher": "🔑",
    "performance": "⚡",
    "coverage": "📊",
    "evidence": "ℹ️",
    "info": "ℹ️",
    "warning": "⚠️",
    "ports": "🚪",
    "port_open": "🟢",
    "port_closed": "🔴",
    "port_filtered": "🟠",
    "cdn": "☁️",
    "discovery": "🔍",
    "image": "🖼️",
    "ocr": "🔤",
    "candidates": "🎯",
    "verified": "✅",
    "failed": "❌",
    "inconclusive": "❔",
    "job": "🆔",
    "reference": "🆔",
    "time": "🕒",
    "ttl": "⏱️",
    "mail": "📧",
    "txt": "📝",
    "subject": "🪪",
    "countdown": "⏳",
    "cookie": "🍪",
    "cache": "🍪",
    "tag": "🏷️",
    "cached": "🗄️",
    "user": "👤",
    "history": "🗂️",
    "report": "📄",
    "ok": "🟢",
    "partial": "🟡",
    "bad": "🔴",
    "unknown": "⚪",
    "cancel": "🛑",
    "scan": "🔄",
    "done": "✅",
    "denied": "⛔",
}

# Evidence vocabulary.  A missing check is never presented as a negative
# result.
CONFIRMED = "CONFIRMED"
DETECTED = "DETECTED"
POSSIBLE = "POSSIBLE"
UNKNOWN = "UNKNOWN"
NOT_TESTED = "NOT TESTED"
NOT_APPLICABLE = "NOT APPLICABLE"
FAILED = "FAILED"

CONFIDENCE_WORDS = (
    CONFIRMED, DETECTED, POSSIBLE, UNKNOWN,
    NOT_TESTED, NOT_APPLICABLE, FAILED,
)

_MISSING = {"", "none", "null", "n/a", "na"}

# Mathematical bold sans capitals and digits.  Widely supported; used for
# headings only, so copyable values are unaffected.
_BOLD_SANS = {
    **{c: chr(0x1D5D4 + i) for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ")},
    **{c: chr(0x1D7EC + i) for i, c in enumerate("0123456789")},
}


def display(text):
    """Return a heading in the DEIZZEN display face (capitals only)."""
    return "".join(_BOLD_SANS.get(c, c) for c in str(text or "").upper())


_UNSTYLE = {value: key for key, value in _BOLD_SANS.items()}


def unstyle(text):
    """Turn a display heading back into plain ASCII capitals."""
    return "".join(_UNSTYLE.get(c, c) for c in str(text or ""))


def is_display(text):
    return any(0x1D5D4 <= ord(c) <= 0x1D60E for c in str(text or ""))


def signature(title=None, meta=None):
    """Level 1 signature heading for an intelligence report."""
    lines = [BRAND, RULE]
    if title:
        lines.append(display(str(title).upper()))
    if meta:
        lines.append(NOTE_PREFIX + str(meta))
    return lines


def admin_signature(title):
    """Level 1 heading for an administrative message."""
    return [
        "👑 DEIZZEN HOSTINTEL · ADMIN CONTROL CENTER",
        ADMIN_RULE,
        display(str(title).upper()),
    ]


# The old placeholder mark, and the mark a title with no emoji of its own
# gets.  A page never shows the raw placeholder.
PLACEHOLDER_MARKS = {"", "◆", "◇"}
DEFAULT_CATEGORY_GLYPH = "📌"

# One emoji per known page title, so the same page always carries the same
# mark no matter which caller builds it.
TITLE_GLYPH = {
    "REPORTS AND ANALYTICS": "📈",
    "INVALID CANCEL REQUEST": "⚠️",
    "REPORT NOT AVAILABLE": "📄",
    "INSUFFICIENT PERMISSIONS": "⛔",
    "SELECT SCAN CATEGORIES": "🎛️",
}


def category(emoji, title):
    """Level 2 information category heading.

    A known title always carries its own mark, so one page looks the same
    everywhere.  A missing or placeholder mark is resolved here, never shown.
    """
    key = str(title or "").strip().upper()
    mark = str(emoji).strip() if emoji else ""
    known = TITLE_GLYPH.get(key)
    if known and mark in PLACEHOLDER_MARKS:
        mark = known
    elif mark in PLACEHOLDER_MARKS:
        mark = DEFAULT_CATEGORY_GLYPH
    return f"{mark} {display(key)}"


category_line = category


def field(label, value, mono=True):
    """Level 3/4 compact field: label and value on one line."""
    label = str(label or "").strip().rstrip(":")
    text = value
    if isinstance(text, (list, tuple, set)):
        text = ", ".join(str(v) for v in text)
    text = "" if text is None else str(text).strip()
    if text.lower() in _MISSING:
        text = UNKNOWN
    label = label.upper() if mono else label
    return f"{label}: {text}"


def stat(label, value):
    """Level 3/4 numeric field."""
    return field(label, value)


def bullet(text):
    return f"- {str(text).strip()}"


def note(text):
    """Level 5 supporting line."""
    return NOTE_PREFIX + str(text).strip()


def warning(text):
    return f"{GLYPH['warning']} {str(text).strip()}"


def divider():
    return ""


def footer():
    return ["", RULE, SIGNATURE]


def evidence(level, text):
    """A finding with an explicit evidence tag."""
    return f"- {str(text).strip()} [{level}]"


def confidence(level):
    key = str(level or "").strip().upper()
    return key if key in CONFIDENCE_WORDS else UNKNOWN


def status_word(value):
    """Map an overall status to a glyph and a word."""
    key = str(value or "").strip().upper()
    if key in ("SUCCESS", "COMPLETED", "OK", "OPERATIONAL", "APPROVED", "ACTIVE"):
        return GLYPH["ok"], key
    if key in ("PARTIAL", "PARTIALLY COMPLETED", "PENDING", "UNKNOWN"):
        return GLYPH["partial"], key
    if key in ("CANCELLED", "CANCELED", "BLOCKED", "REVOKED", "DOWN", "FAILED", "ERROR", "INTERRUPTED"):
        return GLYPH["bad"], key
    return GLYPH["unknown"], key or UNKNOWN


def status_field(label, value):
    glyph, word = status_word(value)
    return f"{str(label).upper()}: {glyph} {word}"


def flag(value):
    """True / False / unknown as words, not invented confidence."""
    if value is True:
        return "YES"
    if value is False:
        return "NO"
    return UNKNOWN


def yes_no(value, yes="🟢 YES", no="🔴 NO"):
    if value is True:
        return yes
    if value is False:
        return no
    return f"{GLYPH['unknown']} {UNKNOWN}"


def progress_bar(percent, width=12):
    """A bar that shows a real completed-stage percentage."""
    try:
        value = max(0, min(100, int(percent)))
    except (TypeError, ValueError):
        value = 0
    filled = round(width * value / 100)
    return "▰" * filled + "▱" * (width - filled)


def page_marker(index, total):
    return note(f"Part {index} of {total}")


def brand_line():
    return SIGNATURE
