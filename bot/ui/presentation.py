"""Shared user-facing presentation vocabulary.

This module is the single place for the permanent DEIZZEN HOSTINTEL report
standard: section emojis, status labels, safe label truncation and the
structured Admin Panel export completion message.  It only formats values
that callers already have; it never invents findings.
"""
import re

from bot.ui import design

# Standard section vocabulary.  The same meaning always uses the same mark.
SECTION_EMOJI = {
    "overview": "🎯",
    "target": "🌐",
    "statistics": "📊",
    "dns": "📡",
    "ip": "🌍",
    "hosting": "🏢",
    "tls": "🔐",
    "http": "🔄",
    "server": "🖥️",
    "cdn": "☁️",
    "discovery": "🔎",
    "security": "🛡️",
    "limitations": "⚠️",
    "metadata": "⏱️",
    "reports": "📄",
    "history": "📚",
    "warning": "⚠️",
    "failure": "❌",
    "success": "✅",
    "access": "🔒",
}

# Status vocabulary.  A missing check is never presented as a failure.
STATUS_LABELS = {
    "SUCCESS": "✅ SUCCESSFUL",
    "OK": "✅ SUCCESSFUL",
    "SUCCESSFUL": "✅ SUCCESSFUL",
    "COMPLETED": "✅ SUCCESSFUL",
    "READY": "✅ READY",
    "ACTIVE": "✅ ACTIVE",
    "APPROVED": "✅ APPROVED",
    "VERIFIED": "✅ VERIFIED",
    "LIVE": "✅ LIVE",
    "FAILED": "❌ FAILED",
    "ERROR": "❌ FAILED",
    "REJECTED": "❌ REJECTED",
    "DEAD": "❌ DEAD",
    "INCONCLUSIVE": "⚠️ INCONCLUSIVE",
    "PARTIAL": "⚠️ INCONCLUSIVE",
    "INTERRUPTED": "⚠️ INCONCLUSIVE",
    "UNVERIFIED": "⚠️ UNVERIFIED",
    "BLOCKED": "🚫 BLOCKED",
    "PENDING": "⏳ PENDING",
    "QUEUED": "⏳ PENDING",
    "RUNNING": "⏳ PENDING",
    "PROCESSING": "⏳ PENDING",
    "NOT TESTED": "➖ NOT TESTED",
    "NOT_TESTED": "➖ NOT TESTED",
    "REDIRECTED": "🔄 REDIRECTED",
    "REACHABLE": "🌐 REACHABLE",
    "CANCELLED": "🛑 CANCELLED",
    "UNKNOWN": "❔ UNKNOWN",
}

# Admin Panel section names used in export notifications.
ADMIN_SECTION_LABELS = {
    "users": "User Management",
    "sources": "Source Registry",
    "scans": "Scan and Operations Management",
    "reports": "Reporting and Analytics",
    "invoices": "Invoice and Payment Management",
    "system": "System Administration",
    "audit": "Audit Logs",
}


# Ordered label vocabulary.  The first matching phrase gives every field
# label an agreed emoji without changing the label text or its value.
LABEL_EMOJI_RULES = (
    (("project owner",), "👑"),
    (("developed by", "developer"), "🛠️"),
    (("telegram id", "user id", "owner id", "chat id"), "🆔"),
    (("username", "user ", "owner"), "👤"),
    (("account state", "account status", "access state"), "🔐"),
    (("scan reference", "discovery reference", "report reference", "reference", "session", "job id", "scan id", "report id", "evidence id", "request id"), "🆔"),
    (("custom field", "field", "value", "attribute"), "🏷️"),
    (("priority checks", "priority hosts", "priority candidates", "priority"), "⭐"),
    (("verified hosts", "verified working", "verified usable", "verified result", "verified"), "✅"),
    (("rejected", "failed", "failure", "error", "exception"), "❌"),
    (("warning", "issue", "diagnostic", "limitation", "unverified", "inconclusive"), "⚠️"),
    (("captive portal", "lockdown", "interception", "security", "dnssec"), "🛡️"),
    (("tls", "certificate", "cipher", "sni", "https"), "🔐"),
    (("websocket", "port", "connection", "open ports"), "🔌"),
    (("response time", "elapsed", "timing", "ttfb", "ttl"), "⏱️"),
    (("scan date", "date", "timestamp", "observed at", "created at", "completed at", "finished at", "generated at", "expires", "expiry"), "📅"),
    (("hosting", "provider", "organization", "organisation", "asn", "country", "hotspot"), "🏢"),
    (("cdn", "proxy"), "☁️"),
    (("operating system", "system", "os"), "💻"),
    (("server", "technology", "web server"), "🖥️"),
    (("http", "http / https", "http and https"), "🌍"),
    (("redirect", "final url", "destination", "canonical", "url", "hop"), "🔗"),
    (("dns record", "dns ttl", "dns", "resolver", "reverse dns", "ptr", "nameserver"), "📡"),
    (("ipv4", "ipv6", "ip address", "ip"), "📡"),
    (("hostname", "parent host", "root domain", "domain", "host"), "🌐"),
    (("target", "current target", "selected target"), "🎯"),
    (("image", "filename", "file name", "file", "format", "mime"), "🖼️"),
    (("classification", "category", "result", "status", "state", "kind", "type"), "📋"),
    (("reason", "evidence", "source", "provenance", "verification"), "📌"),
    (("activity", "candidates checked", "candidates", "total", "count", "records", "hosts", "targets", "roots", "operations", "linked", "checks", "resources", "references", "relationships", "characters", "bytes", "size", "page"), "📊"),
    (("selected", "selection", "awaiting", "remaining", "unprocessed"), "🎯"),
    (("progress", "current operation", "current activity", "engine", "settings", "mode", "method"), "🔄"),
    (("download", "export", "report"), "📥"),
    (("contact", "telegram", "whatsapp", "phone", "admin"), "📩"),
    (("extracted", "ocr", "text", "title", "note", "input", "limit", "accepted", "path"), "📝"),
)


def _has_leading_emoji(text):
    value = str(text or "").lstrip()
    if not value:
        return False
    first = value[0]
    return not (first.isalnum() or first in "([{</")


def label_emoji(label):
    """Return the standard emoji for a field label, or a neutral pin.

    Single-word phrases match a whole word, so ``os`` never matches ``host``.
    """
    value = str(label or "").strip().lower()
    words = set(re.findall(r"[a-z0-9]+", value))
    for phrases, emoji in LABEL_EMOJI_RULES:
        for phrase in phrases:
            if " " in phrase:
                if phrase in value:
                    return emoji
            elif phrase in words:
                return emoji
    return "📌"


def field_label(label):
    """Prefix a field label with its agreed emoji once."""
    text = str(label or "").strip()
    if not text:
        return ""
    if _has_leading_emoji(text):
        return text
    return "%s %s" % (label_emoji(text), text)


def section_heading(key, title=None):
    """Return one standard section heading with its vocabulary emoji."""
    emoji = SECTION_EMOJI.get(str(key or "").lower(), "📌")
    return design.category(emoji, title or str(key or "").replace("_", " ").title())


def status_label(value):
    """Return the standard status label without changing the finding."""
    key = str(value or "UNKNOWN").strip().upper()
    return STATUS_LABELS.get(key, "ℹ️ " + key)


def status_line(label, value):
    """Return one labelled status field using the standard status label."""
    return design.field(label, status_label(value))


def truncate_label(text, limit=60):
    """Trim a button label while keeping the start of the identifier."""
    value = str(text or "")
    if len(value) <= limit:
        return value
    return value[:max(1, limit - 1)].rstrip() + "…"


def admin_export_message(meta):
    """Build the structured completion message from actual export metadata."""
    meta = meta or {}
    fmt = str(meta.get("format") or "").lower()
    is_xlsx = fmt == "xlsx"
    title = "EXCEL EXPORT COMPLETED" if is_xlsx else "CSV EXPORT COMPLETED"
    emoji = "📗" if is_xlsx else "📄"
    section = str(meta.get("section") or "")
    section_label = ADMIN_SECTION_LABELS.get(
        section.lower(), section.replace("_", " ").title(),
    )
    lines = [
        design.category(emoji, title), "",
        design.field("📂 Section", section_label),
        design.field("📊 Records exported", meta.get("records", 0)),
    ]
    if is_xlsx:
        worksheets = meta.get("worksheets") or []
        lines.append(design.field("📑 Worksheets", ", ".join(worksheets)))
    range_key = str(meta.get("range_key") or "all")
    if range_key != "all":
        lines.append(design.field("📅 Date range", range_key))
    if meta.get("query"):
        lines.append(design.field("🔎 Filter", meta.get("query")))
    lines.append(design.field("⏱️ Generated", meta.get("generated_at") or design.UNKNOWN))
    lines.append(design.field("✅ Status", "Completed"))
    return "\n".join(lines)
