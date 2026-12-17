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

def _brand_value(name):
    from bot.ui import emoji as registry
    if name == "BRAND":
        return registry.get("brand.primary", "⚡") + " DEIZZEN HOSTINTEL"
    if name == "SIGNATURE":
        return registry.get("brand.signature", "⚡") + " POWERED BY DEIZZEN 001"
    if name == "OWNER_LINE":
        return registry.get("brand.owner", "👑") + " Project Owner: Deizzen"
    if name == "DEV_LINE":
        return registry.get("brand.developer", "🛠️") + " Developed by: Team Deizzen"
    raise AttributeError(name)


def __getattr__(name):
    if name in ("BRAND", "SIGNATURE", "OWNER_LINE", "DEV_LINE"):
        return _brand_value(name)
    raise AttributeError(name)
RULE = "━━━━━━━━━━━━━━━━━━━━"
ADMIN_RULE = "▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬"
NOTE_PREFIX = "·· "
INDENT = "  "

# Static fallback marks.  Actual lookups go through the dynamic GLYPH mapping
# below, which resolves the centralized emoji registry and falls back here.
_LEGACY_GLYPH = {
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


class _GlyphMap:
    """Dynamic view of the centralized emoji registry with safe fallbacks."""

    def _value(self, key):
        try:
            from bot.ui import emoji as registry
            mapped = registry.key_for_glyph(key)
            if mapped:
                value = registry.get(mapped, _LEGACY_GLYPH.get(key, "📌"))
                if value:
                    return value
        except Exception:
            pass
        return _LEGACY_GLYPH.get(key, "📌")

    def __getitem__(self, key):
        return self._value(key)

    def get(self, key, default=None):
        value = self._value(key) if key in _LEGACY_GLYPH else None
        return value if value is not None else default

    def __iter__(self):
        return iter(_LEGACY_GLYPH)

    def __len__(self):
        return len(_LEGACY_GLYPH)

    def __contains__(self, key):
        return key in _LEGACY_GLYPH

    def keys(self):
        return _LEGACY_GLYPH.keys()

    def values(self):
        return [self._value(k) for k in _LEGACY_GLYPH]

    def items(self):
        return [(k, self._value(k)) for k in _LEGACY_GLYPH]


GLYPH = _GlyphMap()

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


def _display_face(text):
    return "".join(_BOLD_SANS.get(c, c) for c in str(text or "").upper())


def display(text):
    """Return a heading in the DEIZZEN display face with its agreed emoji."""
    from bot.ui import presentation
    raw = str(text or "")
    if raw.strip() and not presentation._has_leading_emoji(raw):
        raw = presentation.field_label(raw)
    return _display_face(raw)


_UNSTYLE = {value: key for key, value in _BOLD_SANS.items()}


def unstyle(text):
    """Turn a display heading back into plain ASCII capitals."""
    return "".join(_UNSTYLE.get(c, c) for c in str(text or ""))


def is_display(text):
    return any(0x1D5D4 <= ord(c) <= 0x1D60E for c in str(text or ""))


def signature(title=None, meta=None):
    """Level 1 signature heading for an intelligence report."""
    lines = [_brand_value("BRAND"), RULE]
    if title:
        lines.append(display(str(title).upper()))
    if meta:
        lines.append(NOTE_PREFIX + str(meta))
    return lines


def admin_signature(title):
    """Level 1 heading for an administrative message."""
    from bot.ui import emoji as registry
    return [
        registry.get("brand.admin", "👑") + " DEIZZEN HOSTINTEL · ADMIN CONTROL CENTER",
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
    if known:
        try:
            from bot.ui import emoji as registry
            slug = "admin.reporting" if key == "REPORTS AND ANALYTICS" else None
            if slug:
                known = registry.get(slug, known)
        except Exception:
            pass
    if known and mark in PLACEHOLDER_MARKS:
        mark = known
    elif mark in PLACEHOLDER_MARKS:
        mark = DEFAULT_CATEGORY_GLYPH
    return f"{mark} {_display_face(key)}"


category_line = category


def field(label, value, mono=True):
    """Level 3/4 compact field: emoji label and value on one line."""
    from bot.ui import presentation
    label = presentation.field_label(str(label or "").strip().rstrip(":"))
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
    return ["", RULE, _brand_value("SIGNATURE")]


def evidence(level, text):
    """A finding with an explicit evidence tag."""
    return f"- {str(text).strip()} [{level}]"


def confidence(level):
    key = str(level or "").strip().upper()
    return key if key in CONFIDENCE_WORDS else UNKNOWN


def status_word(value):
    """Map an overall status to a glyph and a word."""
    key = str(value or "").strip().upper()
    if key in ("SUCCESS", "SUCCESSFUL", "COMPLETED", "OK", "OPERATIONAL", "APPROVED", "ACTIVE", "VERIFIED", "PAID", "DELIVERED", "RESOLVED", "READY", "LIVE"):
        return GLYPH["ok"], key
    if key in ("PARTIAL", "INCONCLUSIVE", "PARTIALLY COMPLETED", "PARTIALLY PAID", "PENDING", "QUEUED", "RUNNING", "PROCESSING", "UNKNOWN", "UNVERIFIED", "UNPAID", "OPEN", "PENDING_REVIEW", "INTERRUPTED"):
        return GLYPH["partial"], key
    if key in ("CANCELLED", "CANCELED", "BLOCKED", "REVOKED", "SUSPENDED", "REJECTED", "DOWN", "FAILED", "ERROR", "INTERRUPTED", "OVERDUE", "UNRESOLVED"):
        return GLYPH["bad"], key
    if key == "REDIRECTED":
        return GLYPH["scan"], key
    if key == "REACHABLE":
        return GLYPH["host"], key
    if key == "NOT TESTED":
        return GLYPH["unknown"], key
    return GLYPH["unknown"], key or UNKNOWN


def status_field(label, value):
    from bot.ui import presentation
    glyph, word = status_word(value)
    return f"{presentation.field_label(str(label)).upper()}: {glyph} {word}"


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
    return _brand_value("SIGNATURE")
