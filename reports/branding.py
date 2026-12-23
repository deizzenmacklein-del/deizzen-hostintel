"""Shared document branding for every generated or downloadable file.

One module owns the brand, signature and contact values.  PDF, CSV and Excel
writers call these helpers so the same identity appears in every document.
"""

import re
import unicodedata

BRAND = "DEIZZEN HOSTINTEL"
POWERED_BY = "POWERED BY DEIZZEN 001"

# Downloadable files are plain professional documents: no interface emoji,
# dingbats, variation selectors or decorative box drawing characters.
_ILLEGAL_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

_EMOJI_RE = re.compile(
    "["
    "\U0001F000-\U0001FAFF"  # emoji and pictographs
    "\u2190-\u21FF"          # arrows
    "\u2300-\u23FF"          # technical symbols
    "\u2460-\u24FF"          # enclosed numbers and letters
    "\u25A0-\u27BF"          # geometric shapes, dingbats and check marks
    "\u2B00-\u2BFF"          # stars and extra symbols
    "\uFE0F\uFE0E\u200D\u20E3"
    "]"
)


def export_text(value, arrow="->"):
    """Return clean text for PDF, CSV and Excel files."""
    if value is None:
        return ""
    text = str(value)
    # Remove XML/control characters that cannot be stored safely in exports.
    text = _ILLEGAL_CONTROL_RE.sub("", text)
    text = text.replace("\u2192", arrow).replace("\u21a9", arrow)
    text = text.replace("\u27f6", arrow)
    text = unicodedata.normalize("NFKD", text)
    out = []
    for ch in text:
        if _EMOJI_RE.fullmatch(ch):
            continue
        if 0x1D400 <= ord(ch) <= 0x1D7FF:
            continue
        if ch in "\ufe0f\ufe0e\u200d":
            continue
        out.append(ch)
    cleaned = "".join(out)
    cleaned = cleaned.replace("\u2501", "-").replace("\u2500", "-")
    cleaned = cleaned.replace("\u25ac", "-").replace("\u00b7", "-")
    cleaned = cleaned.replace("\u2014", "-").replace("\u2013", "-")
    cleaned = cleaned.replace("\u2264", "<=").replace("\u2265", ">=")
    cleaned = cleaned.replace("\u00a0", " ")
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    cleaned = "\n".join(line.strip() for line in cleaned.splitlines())
    return cleaned.strip()


def neutralize_formula(value):
    """Stop spreadsheet software from treating remote text as a formula."""
    text = str(value or "")
    if text in ("-", "+", "@", "="):
        return text
    if text[:1] in ("=", "+", "-", "@", "\t", "\r", "\n"):
        return "'" + text
    return text


def _powered_by():
    return POWERED_BY


PREPARED_BY = "DEIZZEN"
CONTACT_PHONE = "011 448 9522"
TELEGRAM_USERNAME = "@deizzen"
TELEGRAM_URL = "https://t.me/deizzen"
WHATSAPP = "011 44895 22"
WHATSAPP_USERNAME = "@deizzen001"
WHATSAPP_URL = "https://wa.me/254114489522"
CALL_URL = "tel:+254114489522"


def owner_label(owner):
    """Readable identity of the report owner.  Never falls back to the admin."""
    if isinstance(owner, dict):
        username = str(owner.get("username") or "").strip().lstrip("@")
        display = str(owner.get("display_name") or owner.get("full_name") or "").strip()
        telegram_id = owner.get("telegram_id") or owner.get("id")
        if username and telegram_id:
            return "@%s (ID %s)" % (username, telegram_id)
        if username:
            return "@%s" % username
        if display and telegram_id:
            return "%s (ID %s)" % (display, telegram_id)
        if telegram_id:
            return "Telegram ID %s" % telegram_id
        if display:
            return display
        return "Account not available"
    if owner not in (None, ""):
        return str(owner)
    return "Account not available"


def branding_rows(owner=None, report_type=None, generated_at=None):
    """Two-column rows used by CSV and structured documents."""
    rows = [
        ("Brand", BRAND),
        ("Powered by", _powered_by()),
        ("Prepared by", PREPARED_BY),
        ("Contact phone", CONTACT_PHONE),
        ("Telegram", TELEGRAM_USERNAME),
        ("Telegram link", TELEGRAM_URL),
        ("WhatsApp", WHATSAPP),
        ("WhatsApp username", WHATSAPP_USERNAME),
    ]
    if owner is not None:
        rows.append(("Report owner", owner_label(owner)))
    if report_type:
        rows.append(("Report type", report_type))
    if generated_at:
        rows.append(("Generated at", generated_at))
    return rows


def branding_lines(owner=None, report_type=None, generated_at=None):
    """Plain-text information block for downloadable documents."""
    lines = ["", "DOCUMENT INFORMATION"]
    for key, value in branding_rows(owner, report_type, generated_at):
        lines.append("%s: %s" % (export_text(key), export_text(value)))
    lines.append(_powered_by())
    return lines


def append_branding(text, owner=None, report_type=None, generated_at=None):
    """Append one clean branding block and remove interface emoji."""
    body = export_text(text).rstrip()
    if "DOCUMENT INFORMATION" in body and "Prepared by: DEIZZEN" in body:
        return body
    return "\n".join([body, *branding_lines(owner, report_type, generated_at)])
