"""Shared user-facing presentation vocabulary.

This module is the single place for the permanent DEIZZEN HOSTINTEL report
standard: section emojis, status labels, safe label truncation and the
structured Admin Panel export completion message.  It only formats values
that callers already have; it never invents findings.
"""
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
