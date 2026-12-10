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

# One emoji per idea, used in the same way everywhere.
GLYPH = {
    "target": "🎯",
    "dns": "📡",
    "network": "🌐",
    "security": "🛡️",
    "tech": "🧠",
    "server": "🖥️",
    "http": "🚀",
    "ip": "📍",
    "performance": "⚡",
    "coverage": "📊",
    "evidence": "📜",
    "warning": "⚠️",
    "tls": "🔒",
    "ports": "🔌",
    "cdn": "☁️",
    "job": "🆔",
    "time": "⏱️",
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
        "🛡️ DEIZZEN HOSTINTEL · CONTROL",
        ADMIN_RULE,
        display(str(title).upper()),
    ]


def category(emoji, title):
    """Level 2 information category heading."""
    mark = f"{emoji} " if emoji else "◆ "
    return f"{mark}{display(str(title).upper())}"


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
    if key in ("CANCELLED", "CANCELED", "BLOCKED", "REVOKED", "DOWN", "FAILED", "ERROR"):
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


def coverage_label(value):
    """Short status word and glyph for one coverage entry.

    A successful check reads ``OK``.  Longer words such as ``COMPLETED`` are
    not repeated in the report.
    """
    state = str(value or "").strip().upper()
    detail = ""
    if "(" in state:
        detail = " " + state[state.index("("):]
    if state.startswith("COMPLETED") or state == "OK":
        return GLYPH["ok"], "OK"
    if state.startswith("PARTIAL"):
        return GLYPH["partial"], "PARTIAL"
    if state.startswith("FAIL"):
        return GLYPH["bad"], "FAILED"
    if state.startswith("NOT APPLICABLE"):
        return GLYPH["unknown"], "N/A" + detail
    if state.startswith("NOT TESTED"):
        return GLYPH["unknown"], "NOT TESTED" + detail
    if state.startswith("UNAVAILABLE"):
        return GLYPH["unknown"], "UNAVAILABLE"
    return GLYPH["unknown"], state or UNKNOWN


def coverage(coverage_map, order=None):
    """Intelligence coverage block: OK, partial, untested, failed."""
    data = coverage_map or {}
    keys = list(order or data.keys())
    lines = [category(GLYPH["coverage"], "Intelligence Coverage")]
    if not keys:
        lines.append(note("No module reported its coverage."))
        return lines
    for key in keys:
        mark, word = coverage_label(data.get(key, NOT_TESTED))
        lines.append(f"{str(key).replace('_', ' ').upper()}: {mark} {word}")
    return lines


def page_marker(index, total):
    return note(f"Part {index} of {total}")


def brand_line():
    return SIGNATURE
