"""Shared document branding for every generated or downloadable file.

One module owns the brand, signature and contact values.  PDF, TXT and CSV
writers call these helpers so the same identity appears in every document.
"""

from bot.ui import emoji as _registry

BRAND = "DEIZZEN HOSTINTEL"
POWERED_BY = "⚡ POWERED BY DEIZZEN 001"


def _powered_by():
    return _registry.get("brand.signature", "⚡") + " POWERED BY DEIZZEN 001"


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
    """Emoji-labelled information block for text documents."""
    lines = ["", _registry.get("documents.information", "📄") + " DOCUMENT INFORMATION"]
    for key, value in branding_rows(owner, report_type, generated_at):
        lines.append(_registry.get("documents.field", "🏷️") + " %s: %s" % (key, value))
    lines.append(_powered_by())
    return lines


def append_branding(text, owner=None, report_type=None, generated_at=None):
    """Append the full branding block once, preserving the report content."""
    body = str(text or "").rstrip()
    if "DOCUMENT INFORMATION" in body and "Prepared by: DEIZZEN" in body:
        return body
    return "\n".join([body, *branding_lines(owner, report_type, generated_at)])
