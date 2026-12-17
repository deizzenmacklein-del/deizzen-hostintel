"""Shared Admin Panel data export service.

Every administrative section uses this one service and only offers CSV and
genuine Excel XLSX data exports.  Branding and preparation details live on the
Metadata sheet, never in the scan-data columns.  Secret columns (passwords,
tokens, API keys, recovery secrets) are never selected or exported.
"""
from __future__ import annotations

import base64
import hashlib
import logging
from datetime import datetime, timedelta, timezone

from database.db import get_db
from security.auth import (
    PERM_ADMIN_MGMT, PERM_AUDIT_LOGS, PERM_BACKUPS_RECOVERY, PERM_DATABASE_OPS,
    PERM_INVOICE_MGMT, PERM_NOTIFICATIONS, PERM_PROVIDER_CONFIG, PERM_REPORTS,
    PERM_REQUEST_APPROVAL, PERM_SCAN_CANCEL, PERM_SCAN_MGMT, PERM_SOURCE_MGMT,
    PERM_SYSTEM, PERM_SYSTEM_SETTINGS, PERM_USER_MGMT,
)

logger = logging.getLogger(__name__)

ADMIN_FORMATS = ("xlsx", "csv")
REPORT_RANGES = ("all", "today", "7d", "30d")
AUDIT_RANGES = ("all", "7d", "30d")
ARCHIVE_SCAN_LIMIT = 200
ARCHIVE_IMAGE_LIMIT = 200
ARCHIVE_REPORT_LIMIT = 100

# Explicit allowlist for exported system settings.  New or unknown settings are
# excluded by default, including recovery, payment and credential material.
EXPORTABLE_SYSTEM_SETTINGS = frozenset({
    "app_name", "branding_signature", "timezone", "registration_enabled",
    "scanner_default_mode", "scanner_default_timeout", "scan_concurrency",
    "report_default_format", "report_default_layout", "bulk_max_hosts",
    "support_telegram", "support_phone",
})


class AdminExportError(ValueError):
    """Controlled export error that is safe to show to an administrator."""


_QUERY_CACHE = {}


def encode_admin_query(query):
    """Encode an active search term for an admin export callback.

    Short terms are self-contained in the callback.  Longer terms use a
    bounded in-process token so Telegram's 64-byte callback limit is respected.
    """
    text = str(query or "")
    raw = text.encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if len(encoded) <= 20:
        return encoded
    digest = hashlib.sha256(raw).hexdigest()[:16]
    _QUERY_CACHE[digest] = text
    while len(_QUERY_CACHE) > 512:
        _QUERY_CACHE.pop(next(iter(_QUERY_CACHE)))
    return "~" + digest


def decode_admin_query(token):
    """Decode a search term from an export callback.

    ``None`` means no token was supplied.  Any supplied but malformed token
    raises ``AdminExportError`` so a filtered export can never silently become
    an unfiltered export.
    """
    if token is None:
        return None
    text = str(token)
    if not text:
        raise AdminExportError("The search filter is invalid. Open the filtered view again.")
    if text.startswith("~"):
        key = text[1:]
        if not key or key not in _QUERY_CACHE:
            raise AdminExportError(
                "The search filter is invalid or expired. Open the filtered view again."
            )
        return _QUERY_CACHE[key]
    try:
        raw = text.encode("ascii")
        padded = raw + b"=" * (-len(raw) % 4)
        raw_bytes = base64.b64decode(padded, altchars=b"-_", validate=True)
        canonical = base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")
        if canonical != text.rstrip("="):
            raise ValueError("non-canonical token")
        decoded = raw_bytes.decode("utf-8")
    except Exception:
        raise AdminExportError(
            "The search filter is invalid. Open the filtered view again."
        ) from None
    if not decoded.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in decoded):
        raise AdminExportError("The search filter is invalid. Open the filtered view again.")
    return decoded

# Section -> allowed views.  ``overview`` is always available.
SECTION_VIEWS = {
    "users": (
        "overview", "all", "pending", "approved", "rejected", "blocked",
        "suspended", "admins", "permissions", "search", "activity",
    ),
    "sources": (
        "overview", "all", "domains", "hosts", "subdomains", "ipv4", "ipv6",
        "imported", "discovered", "verified", "unverified", "rejected",
        "duplicates", "history",
    ),
    "scans": (
        "overview", "all", "running", "queued", "completed", "failed",
        "cancelled", "host_scans", "image_scans", "discovery", "websocket",
        "port_scans", "workers", "failures",
    ),
    "reports": (
        "overview", "analytics", "scans", "users", "sources", "reports",
        "archive", "statistics", "report_history", "export_history",
        "activity", "evidence",
    ),
    "invoices": (
        "overview", "all", "draft", "unpaid", "partially_paid", "paid",
        "overdue", "cancelled", "payments",
    ),
    "system": (
        "overview", "config", "security", "providers", "notifications",
        "maintenance", "database", "backup", "retention", "app",
    ),
    "audit": (
        "overview", "events", "all", "users", "admin", "security", "scan",
        "invoice", "backup", "settings", "access", "exports",
    ),
}


def export_permissions(section, view):
    """Return the permissions required by the matching Admin Panel screen.

    Returns ``None`` for an unsupported section or view.  The router checks
    this result on every export callback.
    """
    section = str(section or "").strip().lower()
    view = str(view or "overview").strip().lower()
    if section not in SECTION_VIEWS or view not in SECTION_VIEWS[section]:
        return None
    if section == "users":
        if view in ("admins", "permissions"):
            return (PERM_ADMIN_MGMT, PERM_USER_MGMT)
        return (PERM_USER_MGMT, PERM_REQUEST_APPROVAL)
    if section == "sources":
        return (PERM_SOURCE_MGMT, PERM_SCAN_MGMT)
    if section == "scans":
        return (PERM_SCAN_MGMT, PERM_SCAN_CANCEL)
    if section == "reports":
        return (PERM_REPORTS,)
    if section == "invoices":
        return (PERM_INVOICE_MGMT,)
    if section == "audit":
        return (PERM_AUDIT_LOGS, PERM_SYSTEM)
    if section == "system":
        return {
            "providers": (PERM_PROVIDER_CONFIG, PERM_SYSTEM),
            "notifications": (PERM_NOTIFICATIONS, PERM_SYSTEM),
            "backup": (PERM_BACKUPS_RECOVERY, PERM_SYSTEM),
            "maintenance": (PERM_DATABASE_OPS, PERM_SYSTEM),
            "database": (PERM_DATABASE_OPS, PERM_SYSTEM),
            "retention": (PERM_DATABASE_OPS, PERM_SYSTEM_SETTINGS, PERM_SYSTEM),
        }.get(view, (PERM_SYSTEM_SETTINGS, PERM_SYSTEM))
    return None

# Explicit, non-secret column lists.  Nothing here may contain credentials.
_COLUMNS = {
    "users": ("id", "telegram_id", "username", "display_name", "state",
              "created_at", "updated_at", "last_activity", "approved_at",
              "rejected_reason", "suspended_reason", "blocked_reason"),
    "administrators": ("id", "telegram_id", "is_primary_owner",
                       "is_backup_owner", "permissions", "role", "active",
                       "appointed_at", "removed_at"),
    "sources": ("registry_number", "source_ref", "host", "target_type",
                "origin", "resolved_ip", "http_status", "server_tech",
                "discovery_source", "status", "confidence", "submitted_by",
                "submitted_at", "first_discovered", "last_verified",
                "verification_status"),
    "registry_history": ("registry_number", "change_type", "field_name",
                         "old_value", "new_value", "changed_at"),
    "scan_jobs": ("job_id", "user_telegram_id", "scan_type", "target",
                  "status", "mode", "created_at", "started_at", "finished_at",
                  "error", "retry_count", "worker_id"),
    "image_scans": ("image_scan_id", "user_telegram_id", "filename",
                    "mime_type", "size_bytes", "status", "target_count",
                    "valid_count", "root_domain_count", "ip_count",
                    "created_at", "finished_at", "error"),
    "workers": ("worker_id", "name", "status", "current_task",
                "last_heartbeat", "active_tasks", "failure_count",
                "updated_at"),
    "report_records": ("report_id", "report_type", "reference", "target",
                       "owner_telegram_id", "format", "status", "filename",
                       "created_at", "generated_at", "error"),
    "export_records": ("export_id", "export_type", "format", "requested_by",
                       "source_reference", "status", "filename", "file_size",
                       "created_at", "finished_at"),
    "invoices": ("invoice_id", "invoice_number", "customer_telegram_id",
                 "status", "currency", "issue_date", "due_date", "subtotal",
                 "discount_amount", "tax_amount", "total", "amount_paid",
                 "balance", "created_at", "updated_at", "issued_at"),
    "invoice_payments": ("payment_id", "invoice_id", "amount", "method",
                         "reference", "note", "status", "submitted_by",
                         "reviewed_by", "reviewed_at", "created_at"),
    "provider_config": ("provider_name", "category", "enabled",
                        "health_status", "last_checked", "last_success",
                        "last_failure", "last_latency_ms", "error_count"),
    "notification_policies": ("policy_key", "event_type", "enabled",
                              "recipient_role", "updated_at"),
    "retention_policies": ("policy_key", "table_name", "retention_days",
                           "protected", "enabled", "updated_at"),
    "audit_logs": ("id", "timestamp", "actor_telegram_id", "action",
                   "target_type", "target_id", "details", "severity",
                   "result"),
    "operation_failures": ("failure_id", "category", "reference_type",
                           "reference_id", "actor_telegram_id", "message",
                           "status", "created_at", "resolved_at"),
    "system_settings": ("key", "value", "updated_at"),
    "backups": ("id", "filename", "created_at", "size_bytes", "verified",
                "backup_type", "status", "reference"),
    "import_records": ("import_id", "user_telegram_id", "module",
                       "source_format", "filename", "status", "total_rows",
                       "accepted_rows", "rejected_rows", "duplicate_rows",
                       "created_at", "finished_at"),
    "user_requests": ("request_id", "user_telegram_id", "category",
                      "subject", "status", "assigned_to", "created_at",
                      "updated_at", "resolved_at"),
    "notifications": ("id", "owner_telegram_id", "category", "event",
                      "subject", "created_at", "read_at"),
    "user_activity": ("id", "user_telegram_id", "activity_type", "detail",
                      "created_at"),
    "evidence_records": ("evidence_id", "image_scan_id", "scan_reference",
                         "owner_telegram_id", "target", "category", "filename",
                         "mime_type", "size_bytes", "processing_status",
                         "caption", "created_at", "updated_at"),
    "system_events": ("id", "category", "severity", "message", "created_at"),
    "bulk_operations": ("bulk_id", "user_telegram_id", "scan_type", "status",
                        "total", "accepted", "rejected", "queued", "running",
                        "completed", "failed", "cancelled", "created_at",
                        "finished_at"),
    "registry_entries": ("registry_number", "source_ref", "host",
                         "target_type", "origin", "resolved_ip", "http_status",
                         "server_tech", "discovery_source", "status",
                         "confidence", "submitted_by", "submitted_at",
                         "first_discovered", "last_verified",
                         "verification_status"),
}


def _safe_rows(rows):
    """Keep only exportable columns, even if a caller passes a wider row."""
    clean = []
    for row in rows or []:
        if isinstance(row, dict):
            clean.append({
                key: value for key, value in row.items()
                if "password" not in key.lower()
                and "secret" not in key.lower()
                and "token" not in key.lower()
                and key.lower() not in ("api_key", "encryption_key")
            })
    return clean


_ALIASES = {"registry_entries": "sources"}


def _sensitive_key(key):
    lowered = str(key or "").lower()
    return any(term in lowered for term in (
        "password", "secret", "token", "api_key", "apikey", "private_key",
        "recovery_code", "credential", "encryption_key", "webhook",
    ))


async def _fetch(table, where="", params=(), limit=50000):
    db = await get_db()
    columns = _COLUMNS.get(table) or _COLUMNS.get(_ALIASES.get(table))
    if not columns:
        raise AdminExportError("Export data is unavailable for this section.")
    try:
        cur = await db.conn.execute(
            "PRAGMA table_info(%s)" % table,
        )
        existing = {row[1] for row in await cur.fetchall()}
    except Exception as exc:
        logger.exception("Admin export schema lookup failed for table %s", table)
        raise AdminExportError("The export data is unavailable right now.") from exc
    selected = [c for c in columns if c in existing]
    if not selected:
        # SQLite returns an empty list for a missing table.  Treat a missing
        # export schema as a failure, not as an empty dataset.
        raise AdminExportError("Export data is unavailable for this section.")
    sql = "SELECT %s FROM %s" % (", ".join(selected), table)
    if where:
        sql += " WHERE " + where
    sql += " ORDER BY rowid DESC LIMIT ?"
    try:
        rows = await db.fetchall(sql, tuple(params) + (limit,))
    except Exception as exc:
        logger.exception("Admin export query failed for table %s", table)
        raise AdminExportError("The export data query failed. Try again later.") from exc
    clean = _safe_rows(rows)
    if table == "system_settings":
        clean = [
            row for row in clean
            if str(row.get("key") or "") in EXPORTABLE_SYSTEM_SETTINGS
            and not _sensitive_key(row.get("key"))
        ]
    return selected, clean


# Readable, emoji-labelled column headings for administrative exports.
_COLUMN_HEADINGS = {
    "id": "🆔 ID", "telegram_id": "🆔 Telegram ID",
    "user_telegram_id": "🆔 User Telegram ID",
    "customer_telegram_id": "🆔 Customer Telegram ID",
    "owner_telegram_id": "🆔 Owner Telegram ID",
    "actor_telegram_id": "🆔 Actor Telegram ID",
    "submitted_by": "👤 Submitted By", "reviewed_by": "👤 Reviewed By",
    "assigned_to": "👤 Assigned To", "requested_by": "👤 Requested By",
    "username": "👤 Username", "display_name": "👤 Display Name",
    "state": "📊 State", "status": "📊 Status",
    "verification_status": "✅ Verification Status", "health_status": "📊 Health Status",
    "processing_status": "📊 Processing Status", "severity": "⚠️ Severity",
    "created_at": "📅 Created At", "updated_at": "📅 Updated At",
    "started_at": "📅 Started At", "finished_at": "📅 Finished At",
    "generated_at": "📅 Generated At", "issued_at": "📅 Issued At",
    "reviewed_at": "📅 Reviewed At", "submitted_at": "📅 Submitted At",
    "first_discovered": "📅 First Discovered", "last_verified": "📅 Last Verified",
    "timestamp": "📅 Timestamp", "changed_at": "📅 Changed At",
    "resolved_at": "📅 Resolved At", "appointed_at": "📅 Appointed At",
    "removed_at": "📅 Removed At", "read_at": "📅 Read At",
    "last_activity": "📅 Last Activity", "last_heartbeat": "📅 Last Heartbeat",
    "last_checked": "📅 Last Checked", "last_success": "📅 Last Success",
    "last_failure": "📅 Last Failure", "due_date": "📅 Due Date",
    "issue_date": "📅 Issue Date", "approved_at": "📅 Approved At",
    "host": "🌐 Host", "target": "🎯 Target", "domain": "🌐 Domain",
    "resolved_ip": "📡 Resolved IP", "source_ref": "🆔 Source Reference",
    "registry_number": "🔢 Registry Number", "job_id": "🆔 Job ID",
    "image_scan_id": "🆔 Image Scan ID", "report_id": "🆔 Report ID",
    "export_id": "🆔 Export ID", "invoice_id": "🆔 Invoice ID",
    "invoice_number": "🧾 Invoice Number", "payment_id": "🆔 Payment ID",
    "evidence_id": "🆔 Evidence ID", "worker_id": "🆔 Worker ID",
    "failure_id": "🆔 Failure ID", "import_id": "🆔 Import ID",
    "request_id": "🆔 Request ID", "bulk_id": "🆔 Bulk ID",
    "scan_type": "🔍 Scan Type", "report_type": "📄 Report Type",
    "format": "📄 Format", "filename": "📄 Filename",
    "error": "⚠️ Error", "details": "📝 Details", "message": "📝 Message",
    "action": "📝 Action", "result": "📊 Result",
    "total": "🔢 Total", "amount_paid": "💳 Amount Paid",
    "balance": "💳 Balance", "subtotal": "💳 Subtotal",
    "discount_amount": "💳 Discount", "tax_amount": "💳 Tax",
    "currency": "💳 Currency", "amount": "💳 Amount",
    "permissions": "🔐 Permissions", "role": "👑 Role",
    "active": "📊 Active", "enabled": "📊 Enabled",
    "is_primary_owner": "👑 Primary Owner", "is_backup_owner": "👑 Backup Owner",
    "key": "🏷️ Key", "value": "🔤 Value",
    "category": "🏷️ Category", "reference": "🆔 Reference",
    "method": "💳 Method", "note": "📝 Note",
}


def _column_heading(column):
    key = str(column or "")
    if key in _COLUMN_HEADINGS:
        return _COLUMN_HEADINGS[key]
    label = key.replace("_", " ").strip().title() or "Field"
    return "🏷️ %s" % label


def _as_table(columns, rows):
    headers = [_column_heading(column) for column in columns]
    data = []
    for row in rows:
        data.append([row.get(column) for column in columns])
    return headers, data


async def _users_view(view, query=None):
    state_map = {
        "pending": "PENDING", "approved": "APPROVED", "rejected": "REJECTED",
        "blocked": "BLOCKED", "suspended": "SUSPENDED",
    }
    if view == "admins":
        columns, rows = await _fetch("administrators")
        return [("👑 Administrator Accounts", *_as_table(columns, rows))]
    if view == "permissions":
        columns, rows = await _fetch("administrators", "active=1")
        keep = [c for c in ("telegram_id", "is_primary_owner",
                            "is_backup_owner", "permissions", "role",
                            "active") if c in columns]
        return [("🔐 Permissions", *_as_table(keep, rows))]
    if view == "activity":
        clauses = []
        params = []
        if query:
            clauses.append("CAST(user_telegram_id AS TEXT)=?")
            params.append(str(query).strip())
        columns, rows = await _fetch("user_activity", " AND ".join(clauses), tuple(params))
        return [("📋 User Activity", *_as_table(columns, rows))]
    clauses = []
    params = []
    if view in state_map:
        clauses.append("state=?")
        params.append(state_map[view])
    if query:
        like = "%" + str(query).strip().lstrip("@") + "%"
        clauses.append(
            "(CAST(telegram_id AS TEXT) LIKE ? OR COALESCE(username,'') LIKE ? "
            "OR COALESCE(display_name,'') LIKE ?)"
        )
        params += [like, like, like]
    columns, rows = await _fetch("users", " AND ".join(clauses), tuple(params))
    if view == "search" or (view not in state_map and query):
        title = "👥 User Search Results"
    elif view in state_map:
        title = "👥 %s Users" % state_map[view]
    else:
        title = "👥 All Users"
    return [(title, *_as_table(columns, rows))]


def _source_matches(row, view):
    rtype = str(row.get("target_type") or "").upper()
    origin = str(row.get("origin") or "").upper()
    status = str(row.get("verification_status") or "").upper()
    raw_status = str(row.get("status") or "").upper()
    if view == "domains":
        return rtype == "DOMAIN"
    if view == "hosts":
        return rtype in ("HOST", "URL")
    if view == "subdomains":
        return rtype == "SUBDOMAIN"
    if view == "ipv4":
        return rtype == "IPV4"
    if view == "ipv6":
        return rtype == "IPV6"
    if view == "imported":
        return origin in ("IMPORT", "IMPORTED")
    if view == "discovered":
        return origin in ("DISCOVERY", "DISCOVERED", "SUBDOMAIN")
    if view == "verified":
        return status == "VERIFIED"
    if view == "unverified":
        return status == "UNVERIFIED"
    if view == "rejected":
        return status == "REJECTED" or raw_status == "REJECTED"
    return True


def _source_query_matches(row, query):
    hay = " ".join(str(row.get(key) or "") for key in (
        "host", "resolved_ip", "source_ref", "registry_number",
        "target_type", "origin", "verification_status",
    )).lower()
    return str(query).lower() in hay


async def _sources_view(view, query=None):
    if view == "history":
        columns, rows = await _fetch("registry_history")
        return [("📜 Source History", *_as_table(columns, rows))]
    columns, rows = await _fetch("registry_entries")
    duplicate_focus = None
    if view == "duplicates" and query:
        raw_query = str(query).strip()
        if raw_query.startswith("#") and raw_query[1:].isdigit():
            duplicate_focus = raw_query[1:]
    if view == "duplicates":
        from bot.handlers.source_registry import (
            detect_duplicates, dismissed_duplicate_pairs, filter_duplicate_rows,
        )
        dismissed = await dismissed_duplicate_pairs()
        groups = detect_duplicates(rows, dismissed_keys=dismissed)
        if duplicate_focus is not None:
            groups = {
                key: group_rows for key, group_rows in groups.items()
                if any(str(item.get("registry_number")) == duplicate_focus
                       for item in group_rows)
            }
        rows = filter_duplicate_rows(rows, groups)
    elif view not in ("overview", "all"):
        rows = [row for row in rows if _source_matches(row, view)]
    if query and duplicate_focus is None:
        rows = [row for row in rows if _source_query_matches(row, query)]
    title = {
        "domains": "🌐 Domains", "hosts": "🔗 Hostnames and URLs",
        "subdomains": "🔎 Subdomains", "ipv4": "4️⃣ IPv4 Addresses",
        "ipv6": "6️⃣ IPv6 Addresses", "imported": "📥 Imported Sources",
        "discovered": "🛰️ Discovered Sources", "verified": "✅ Verified Sources",
        "unverified": "⚪ Unverified Sources", "rejected": "❌ Rejected Sources",
        "duplicates": "🧩 Duplicate Records",
    }.get(view, "🗄️ Sources")
    return [(title, *_as_table(columns, rows))]


async def _scans_view(view):
    type_map = {
        "host_scans": ("HOST_SCAN", "🌐 Host Scans"),
        "discovery": ("DISCOVERY", "🔎 Subdomain Discovery"),
        "websocket": ("WS_TEST", "🔌 WebSocket Tests"),
        "port_scans": ("PORT_SCAN", "🚪 Port Scans"),
    }
    if view in type_map:
        scan_type, title = type_map[view]
        columns, rows = await _fetch("scan_jobs", "scan_type=?", (scan_type,))
        return [(title, *_as_table(columns, rows))]
    if view == "image_scans":
        columns, rows = await _fetch("image_scans")
        return [("🖼️ Image Scans", *_as_table(columns, rows))]
    if view == "workers":
        columns, rows = await _fetch("workers")
        return [("⚙️ Worker Status", *_as_table(columns, rows))]
    if view == "failures":
        columns, rows = await _fetch("operation_failures")
        return [("🛠️ Operation Failures", *_as_table(columns, rows))]
    status_map = {
        "running": ("status IN ('RUNNING','STARTED')", "🔄 Running Scans"),
        "queued": ("status IN ('PENDING','QUEUED')", "🕒 Queued Scans"),
        "completed": ("status IN ('COMPLETED','SUCCESS')", "✅ Completed Scans"),
        "failed": ("status IN ('FAILED','ERROR')", "❌ Failed Scans"),
        "cancelled": ("status='CANCELLED'", "⛔ Cancelled Scans"),
    }
    if view in status_map:
        where, title = status_map[view]
        columns, rows = await _fetch("scan_jobs", where)
        return [(title, *_as_table(columns, rows))]
    columns, rows = await _fetch("scan_jobs")
    return [("🔍 All Scans", *_as_table(columns, rows))]


async def collect_archive():
    """Shared bounded archive data used by both the screen and the export."""
    db = await get_db()
    scans = await db.fetchall(
        "SELECT job_id, scan_type, target, user_telegram_id, status, created_at "
        "FROM scan_jobs WHERE status IN ('COMPLETED','SUCCESS','PARTIAL','FAILED') "
        "ORDER BY id DESC LIMIT ?",
        (ARCHIVE_SCAN_LIMIT + 1,),
    )
    images = await db.fetchall(
        "SELECT image_scan_id, filename, user_telegram_id, status, created_at "
        "FROM image_scans WHERE status IN ('COMPLETED','PARTIAL','FAILED') "
        "ORDER BY id DESC LIMIT ?",
        (ARCHIVE_IMAGE_LIMIT + 1,),
    )
    records = await db.fetchall(
        "SELECT * FROM report_records ORDER BY id DESC LIMIT ?",
        (ARCHIVE_REPORT_LIMIT + 1,),
    )
    scans_truncated = len(scans) > ARCHIVE_SCAN_LIMIT
    images_truncated = len(images) > ARCHIVE_IMAGE_LIMIT
    records_truncated = len(records) > ARCHIVE_REPORT_LIMIT
    scans = scans[:ARCHIVE_SCAN_LIMIT]
    images = images[:ARCHIVE_IMAGE_LIMIT]
    records = records[:ARCHIVE_REPORT_LIMIT]
    items = []
    for row in scans:
        items.append({
            "report_id": "RPT-" + str(row["job_id"]),
            "report_type": row.get("scan_type"), "reference": row.get("job_id"),
            "target": row.get("target"), "owner": row.get("user_telegram_id"),
            "owner_telegram_id": row.get("user_telegram_id"),
            "format": "PDF/TXT/CSV/XLSX",
            "status": "FAILED" if str(row.get("status")).upper() == "FAILED" else "READY",
            "available": str(row.get("status")).upper() != "FAILED",
            "scan": True, "created_at": row.get("created_at"),
        })
    for row in images:
        items.append({
            "report_id": "RPT-" + str(row.get("image_scan_id")),
            "report_type": "IMAGE_SCAN", "reference": row.get("image_scan_id"),
            "target": row.get("filename"), "owner": row.get("user_telegram_id"),
            "owner_telegram_id": row.get("user_telegram_id"),
            "format": "PDF/TXT/CSV/XLSX",
            "status": "FAILED" if str(row.get("status")).upper() == "FAILED" else "READY",
            "available": str(row.get("status")).upper() != "FAILED",
            "scan": False, "created_at": row.get("created_at"),
        })
    for row in records:
        items.append({
            "report_id": row.get("report_id"), "report_type": row.get("report_type"),
            "reference": row.get("reference"), "target": row.get("target"),
            "owner": row.get("owner_telegram_id"),
            "owner_telegram_id": row.get("owner_telegram_id"),
            "format": row.get("format"), "status": row.get("status"),
            "available": row.get("status") != "FAILED",
            "scan": str(row.get("reference") or "").startswith("SCAN-"),
            "error": row.get("error"), "created_at": row.get("created_at"),
        })
    items.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
    truncated_any = scans_truncated or images_truncated or records_truncated
    limit_message = (
        "Archive results are limited to the newest %d scans, %d image scans, and %d report records. "
        "Older records are not included."
        % (ARCHIVE_SCAN_LIMIT, ARCHIVE_IMAGE_LIMIT, ARCHIVE_REPORT_LIMIT)
    )
    return {
        "items": items, "scans": scans, "images": images, "records": records,
        "truncated": {
            "scans": scans_truncated, "images": images_truncated,
            "records": records_truncated,
        },
        "truncated_any": truncated_any,
        "limit_message": limit_message,
        "limits": {
            "scans": ARCHIVE_SCAN_LIMIT, "images": ARCHIVE_IMAGE_LIMIT,
            "records": ARCHIVE_REPORT_LIMIT,
        },
    }


async def _reports_view(view, range_key="all", query=None, category=None):
    range_key = str(range_key or "all").lower()
    if range_key not in REPORT_RANGES:
        range_key = "all"
    if view == "evidence":
        clauses = []
        params = []
        if category:
            clauses.append("category=?")
            params.append(str(category).strip().upper())
        if query:
            like = "%" + str(query).strip().lower() + "%"
            clauses.append(
                "(LOWER(COALESCE(target,'')) LIKE ? OR LOWER(COALESCE(filename,'')) LIKE ? "
                "OR LOWER(COALESCE(evidence_id,'')) LIKE ? OR LOWER(COALESCE(image_scan_id,'')) LIKE ?)"
            )
            params += [like, like, like, like]
        columns, rows = await _fetch(
            "evidence_records", " AND ".join(clauses), tuple(params),
        )
        return [("🖼️ Image & Visual Evidence", *_as_table(columns, rows))]
    if view == "archive":
        data = await collect_archive()
        columns = ["report_id", "report_type", "reference", "target",
                   "owner_telegram_id", "format", "status", "available",
                   "created_at"]
        sheets = [("📄 Report Archive", *_as_table(columns, data["items"]))]
        if data["truncated_any"]:
            coverage = [
                ["Status", "LIMITED"],
                ["Message", data["limit_message"]],
                ["Scans included", len(data["scans"])],
                ["Scans limit", ARCHIVE_SCAN_LIMIT],
                ["Image scans included", len(data["images"])],
                ["Image scans limit", ARCHIVE_IMAGE_LIMIT],
                ["Report records included", len(data["records"])],
                ["Report records limit", ARCHIVE_REPORT_LIMIT],
            ]
            sheets.append(("ℹ️ Archive Coverage", ["🏷️ Field", "Value"], coverage))
        return sheets
    if view == "report_history":
        columns, rows = await _fetch("report_records")
        return [("📄 Report Generation History", *_as_table(columns, rows))]
    if view == "export_history":
        columns, rows = await _fetch("export_records")
        return [("📤 Export History", *_as_table(columns, rows))]
    if view in ("statistics", "analytics"):
        from bot.handlers.reporting_ops import metrics as reporting_metrics
        m = await reporting_metrics(range_key)
        summary = [
            ["Date range", m["range"]], ["Total scans", m["total_scans"]],
        ]
        for kind, count in sorted(m["scans_by_type"].items()):
            summary.append(["Scans · %s" % kind, count])
        summary += [
            ["Successful scans", m["successful_scans"]],
            ["Failed scans", m["failed_scans"]],
            ["Cancelled scans", m["cancelled_scans"]],
            ["Subdomain discoveries", m["discoveries"]],
            ["Image scans", m["image_scans"]],
            ["WebSocket tests", m["websocket_tests"]],
            ["Reports generated", m["reports_generated"]],
            ["Report generation failures", m["report_failures"]],
            ["Active users", m["active_users"]],
            ["Source registry activity", m["source_activity"]],
        ]
        if view == "statistics":
            db = await get_db()
            _label, days = {"all": ("All time", None), "today": ("Today", 1),
                             "7d": ("Last 7 days", 7), "30d": ("Last 30 days", 30)}[range_key]
            cutoff = ((datetime.now(timezone.utc) - timedelta(days=days - 1)).date().isoformat()
                      if days else None)
            stat_rows = []
            for kind in ("HOST_SCAN", "DISCOVERY", "IMAGE_SCAN", "WS_TEST", "PORT_SCAN", "SNI_SCAN"):
                table = "image_scans" if kind == "IMAGE_SCAN" else "scan_jobs"
                clauses = []
                params = []
                if kind != "IMAGE_SCAN":
                    clauses.append("scan_type=?")
                    params.append(kind)
                if cutoff:
                    clauses.append("created_at >= ?")
                    params.append(cutoff)

                def _count(extra_sql=""):
                    all_clauses = list(clauses)
                    if extra_sql:
                        all_clauses.append(extra_sql.strip().removeprefix("AND ").strip())
                    where = (" WHERE " + " AND ".join(all_clauses)) if all_clauses else ""
                    return db.fetchone(
                        "SELECT COUNT(*) c FROM %s%s" % (table, where),
                        tuple(params),
                    )
                total_row = await _count()
                done_row = await _count(" AND status IN ('COMPLETED','PARTIAL')"
                                        if kind == "IMAGE_SCAN" else
                                        " AND status IN ('COMPLETED','SUCCESS','PARTIAL')")
                fail_row = await _count(" AND status='FAILED'" if kind == "IMAGE_SCAN"
                                        else " AND status IN ('FAILED','ERROR')")
                cancel_row = await _count(" AND status='CANCELLED'")
                stat_rows.append([
                    kind, int((total_row or {}).get("c") or 0),
                    int((done_row or {}).get("c") or 0),
                    int((fail_row or {}).get("c") or 0),
                    int((cancel_row or {}).get("c") or 0),
                ])
            bulk = await db.fetchall(
                "SELECT status, COUNT(*) c FROM bulk_operations GROUP BY status"
            )
            return [
                ("🔢 Scan Statistics", ["Scan type", "Total", "Completed", "Failed", "Cancelled"], stat_rows),
                ("📦 Bulk Operations", ["Status", "Count"],
                 [[row.get("status"), int(row.get("c") or 0)] for row in bulk]),
            ]
        db = await get_db()
        trend = []
        for i in range(6, -1, -1):
            day = (datetime.now(timezone.utc) - timedelta(days=i)).date().isoformat()
            scans_day = await db.fetchone(
                "SELECT COUNT(*) c FROM scan_jobs WHERE substr(created_at,1,10)=?", (day,))
            images_day = await db.fetchone(
                "SELECT COUNT(*) c FROM image_scans WHERE substr(created_at,1,10)=?", (day,))
            reports_day = await db.fetchone(
                "SELECT COUNT(*) c FROM report_records WHERE substr(created_at,1,10)=?", (day,))
            trend.append([
                day, int((scans_day or {}).get("c") or 0),
                int((images_day or {}).get("c") or 0),
                int((reports_day or {}).get("c") or 0),
            ])
        return [
            ("📊 Analytics Dashboard", ["Metric", "Value"], summary),
            ("📅 Last 7 Days", ["Date", "Scans", "Images", "Reports"], trend),
        ]
    if view == "users":
        from bot.handlers.reporting_ops import _cutoff
        label, cutoff = _cutoff(range_key)
        db = await get_db()
        where = " WHERE j.created_at >= ?" if cutoff else ""
        params = (cutoff,) if cutoff else ()
        rows = await db.fetchall(
            "SELECT j.user_telegram_id, u.username, u.state, COUNT(*) scans, "
            "SUM(CASE WHEN j.status IN ('COMPLETED','SUCCESS','PARTIAL') THEN 1 ELSE 0 END) completed "
            "FROM scan_jobs j LEFT JOIN users u ON u.telegram_id=j.user_telegram_id" +
            where + " GROUP BY j.user_telegram_id ORDER BY scans DESC LIMIT 30", params,
        )
        out = []
        for row in rows:
            reports = await db.fetchone(
                "SELECT COUNT(*) c FROM scan_jobs WHERE user_telegram_id=? "
                "AND status IN ('COMPLETED','PARTIAL')", (row.get("user_telegram_id"),),
            )
            out.append({
                "user_telegram_id": row.get("user_telegram_id"),
                "username": row.get("username"), "state": row.get("state"),
                "scans": row.get("scans"), "completed": row.get("completed"),
                "reports": int((reports or {}).get("c") or 0),
            })
        columns = ["user_telegram_id", "username", "state", "scans",
                   "completed", "reports"]
        return [("👥 User Activity Analytics · %s" % label, *_as_table(columns, out))]
    if view == "sources":
        from bot.handlers.reporting_ops import source_analytics_data
        data = await source_analytics_data(range_key)
        summary = [
            ["Date range", data["label"]],
            ["Sources registered", data["total_sources"]],
            ["Sources verified", data["verified"]],
            ["Sources unverified", data["unverified"]],
            ["Sources rejected", data["rejected"]],
            ["Duplicate records", data["duplicates"]],
            ["Discovery observations", data["discovered"]],
            ["Unique discovered hosts", data["discovered_unique"]],
            ["Imports", data["imports"]],
            ["Import items", data["import_items"]],
            ["Accepted import items", data["imports_ok"]],
            ["Rejected import items", data["imports_rejected"]],
        ]
        return [
            ("🛰️ Source & Discovery Analytics", ["Metric", "Value"], summary),
            ("🗂️ Discovery Outcomes", ["Classification", "Count"],
             [[row[0], row[1]] for row in data["outcomes"]]),
        ]
    if view == "scans":
        columns, rows = await _fetch("scan_jobs")
        return [("🔍 Scans", *_as_table(columns, rows))]
    if view == "activity":
        columns, rows = await _fetch("user_activity")
        return [("👥 User Activity", *_as_table(columns, rows))]
    columns, rows = await _fetch("report_records")
    return [("📄 Reports", *_as_table(columns, rows))]


async def _invoices_view(view):
    status_map = {
        "draft": "DRAFT", "unpaid": "UNPAID", "partially_paid": "PARTIALLY_PAID",
        "paid": "PAID", "overdue": "OVERDUE", "cancelled": "CANCELLED",
    }
    if view == "payments":
        columns, rows = await _fetch("invoice_payments")
        return [("💳 Payment Records", *_as_table(columns, rows))]
    columns, rows = await _fetch("invoices")
    if view in status_map:
        wanted = status_map[view]
        filtered = []
        for row in rows:
            status = row.get("status")
            try:
                from billing import invoices as inv
                status = inv.derive_status(
                    row.get("status"), row.get("amount_paid", 0),
                    row.get("total", 0), row.get("balance", 0), row.get("due_date"),
                )
            except Exception:
                pass
            if str(status or "").upper() == wanted:
                row = dict(row, status=status)
                filtered.append(row)
        rows = filtered
        return [("🧾 %s Invoices" % wanted.title().replace("_", " "),
                 *_as_table(columns, rows))]
    return [("🧾 All Invoices", *_as_table(columns, rows))]


async def _system_view(view):
    if view == "providers":
        columns, rows = await _fetch("provider_config")
        return [("🔗 Provider Integrations", *_as_table(columns, rows))]
    if view == "notifications":
        columns, rows = await _fetch("notification_policies")
        return [("🔔 Notification Management", *_as_table(columns, rows))]
    if view == "backup":
        columns, rows = await _fetch("backups")
        return [("💾 Backup and Recovery", *_as_table(columns, rows))]
    if view == "retention":
        columns, rows = await _fetch("retention_policies")
        return [("🗄️ Data Retention", *_as_table(columns, rows))]
    if view == "maintenance":
        columns, rows = await _fetch("operation_failures")
        return [("🛠️ Maintenance", *_as_table(columns, rows))]
    if view == "security":
        columns, rows = await _fetch("system_settings")
        return [("🔐 Security Configuration", *_as_table(columns, rows))]
    if view == "database":
        columns, rows = await _fetch("backups")
        return [("🗄️ Database Backups", *_as_table(columns, rows))]
    if view == "app":
        columns, rows = await _fetch("provider_config")
        return [("ℹ️ Provider Configuration Metadata", *_as_table(columns, rows))]
    columns, rows = await _fetch("system_settings")
    title = "⚙️ General Configuration" if view == "config" else "ℹ️ Application Settings"
    return [(title, *_as_table(columns, rows))]


AUDIT_FILTER_PATTERNS = {
    "users": "%user%", "admin": "%admin%", "security": "%security%",
    "scan": "%scan%", "invoice": "%invoice%", "backup": "%backup%",
    "settings": "%setting%",
}


async def _audit_view(view, range_key="all", query=None):
    clauses = []
    params = []
    if view in ("events", "all", "overview"):
        view = "all"
    if view in AUDIT_FILTER_PATTERNS:
        like = AUDIT_FILTER_PATTERNS[view]
        clauses.append(
            "(LOWER(COALESCE(action,'')) LIKE ? OR LOWER(COALESCE(target_type,'')) LIKE ?)"
        )
        params += [like, like]
    elif view in ("access", "exports"):
        legacy = {
            "access": "action LIKE '%approve%' OR action LIKE '%reject%' OR action LIKE '%block%' OR action LIKE '%suspend%' OR action LIKE '%permission%'",
            "exports": "action LIKE '%export%' OR action LIKE '%report_generated%'",
        }[view]
        clauses.append("(%s)" % legacy)
    if query:
        like = "%" + str(query).lower() + "%"
        clauses.append(
            "(LOWER(COALESCE(action,'')) LIKE ? OR LOWER(COALESCE(target_id,'')) LIKE ? "
            "OR LOWER(COALESCE(details,'')) LIKE ? OR CAST(actor_telegram_id AS TEXT) LIKE ?)"
        )
        params += [like, like, like, like]
    if range_key in ("7d", "30d"):
        days = 7 if range_key == "7d" else 30
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).date().isoformat()
        clauses.append("timestamp >= ?")
        params.append(cutoff)
    columns, rows = await _fetch(
        "audit_logs", " AND ".join(clauses), tuple(params), limit=50000,
    )
    title = {
        "users": "👥 User Events", "admin": "👑 Administrator Actions",
        "security": "🔐 Security Events", "scan": "🔍 Scan Events",
        "invoice": "🧾 Invoice Events", "backup": "💾 Backup Events",
        "settings": "⚙️ Setting Events",
        "access": "👥 Access Changes", "exports": "📤 Export History",
        "all": "📜 All Audit Events",
    }.get(view, "📜 Audit Events")
    return [(title, *_as_table(columns, rows))]


_BUILDERS = {
    "users": _users_view,
    "sources": _sources_view,
    "scans": _scans_view,
    "reports": _reports_view,
    "invoices": _invoices_view,
    "system": _system_view,
    "audit": _audit_view,
}


async def collect_admin_data(section, view, range_key="all", query=None):
    """Return ``[(sheet_title, headers, rows)]`` for one filtered admin view."""
    section = str(section or "").strip().lower()
    view = str(view or "overview").strip().lower()
    range_key = str(range_key or "all").lower()
    if section not in _BUILDERS:
        raise ValueError("Unsupported administrative section.")
    if view not in SECTION_VIEWS[section]:
        raise ValueError("Unsupported administrative view.")
    if section == "reports" and range_key not in REPORT_RANGES:
        range_key = "all"
    if section == "audit" and range_key not in AUDIT_RANGES:
        range_key = "all"
    category = None
    if section == "reports" and view == "evidence" and query:
        from bot.handlers.reporting_ops import parse_evidence_filter
        query, category = parse_evidence_filter(query)
    if section == "users":
        sheets = await _users_view(view, query=query)
    elif section == "sources":
        sheets = await _sources_view(view, query=query)
    elif section == "reports":
        sheets = await _reports_view(
            view, range_key=range_key, query=query, category=category,
        )
    elif section == "audit":
        sheets = await _audit_view(view, range_key=range_key, query=query)
    else:
        sheets = await _BUILDERS[section](view)
    # Every workbook starts with an Overview sheet carrying real counts.
    overview = [("🏷️ Field", "Value")]
    overview.append(("Section", section.title()))
    overview.append(("View", view.title()))
    if section in ("audit", "reports"):
        overview.append(("Date range", range_key))
    if query:
        overview.append(("Search", str(query)))
    if category:
        overview.append(("Category", str(category)))
    overview.append(("Generated at", datetime.now(timezone.utc).isoformat()))
    overview.append(("Worksheets", len(sheets)))
    for title, headers, rows in sheets:
        overview.append(("📄 %s" % title, len(rows)))
    return [("📊 Overview", ["🏷️ Field", "Value"], overview[1:])] + list(sheets)


async def build_admin_export(section, view, fmt, owner=None, generated_at=None,
                             range_key="all", query=None, return_meta=False):
    """Build one admin CSV or XLSX export.  Raises ValueError for any other format.

    With ``return_meta=True`` the result is ``(doc, filename, meta)`` where
    ``meta`` carries the actual record count, worksheet names and timestamp
    used for the user-facing completion message.
    """
    fmt = str(fmt or "").lower()
    if fmt not in ADMIN_FORMATS:
        raise ValueError("Admin Panel exports support only Excel XLSX and CSV.")
    sheets = await collect_admin_data(
        section, view, range_key=range_key, query=query,
    )
    title = "Admin Panel · %s · %s" % (str(section).title(), str(view).title())
    generated = generated_at or datetime.now(timezone.utc).isoformat()
    meta = [("Section", section), ("View", view),
            ("Generated at", generated)]
    if str(section).lower() in ("audit", "reports"):
        meta.append(("Date range", str(range_key or "all")))
    meta_query = query
    meta_category = None
    if str(section).lower() == "reports" and str(view).lower() == "evidence" and query:
        from bot.handlers.reporting_ops import parse_evidence_filter
        meta_query, meta_category = parse_evidence_filter(query)
    if meta_query:
        meta.append(("Search", str(meta_query)))
    if meta_category:
        meta.append(("Category", str(meta_category)))
    coverage = next((item for item in sheets if item[0] == "ℹ️ Archive Coverage"), None)
    if coverage:
        for row in coverage[2]:
            meta.append((str(row[0]), row[1]))
    data_sheets = [item for item in sheets if item[1] != ["🏷️ Field", "Value"]]
    multi_csv = fmt == "csv" and len(data_sheets) > 1
    if fmt == "xlsx":
        from reports.xlsx_report import admin_xlsx
        doc = admin_xlsx(sheets, title, owner=owner, generated_at=generated,
                         report_meta=meta)
        worksheets = ["📊 Overview"] + [item[0] for item in data_sheets] + ["🏷️ Metadata"]
        record_count = sum(len(item[2]) for item in data_sheets)
    else:
        from reports.csv_report import branded_csv
        # CSV is one clean tabular dataset with the column header on row 1.
        # Multi-sheet sections use the primary worksheet; full worksheet
        # coverage stays in the XLSX workbook and its Metadata sheet.
        primary = data_sheets[0] if data_sheets else sheets[-1]
        doc = branded_csv(
            [primary], owner=owner, report_type=title,
            generated_at=generated, report_meta=meta,
        )
        worksheets = [primary[0]]
        record_count = len(primary[2])
    filename = "admin-%s-%s.%s" % (section, view, fmt)
    if multi_csv:
        filename = "admin-%s-%s-primary.csv" % (section, view)
    if return_meta:
        return doc, filename, {
            "section": section,
            "view": view,
            "format": fmt,
            "records": record_count,
            "worksheets": worksheets,
            "generated_at": generated,
            "range_key": range_key,
            "query": query,
            "filename": filename,
        }
    return doc, filename
