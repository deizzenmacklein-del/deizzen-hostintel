"""Shared Admin Panel data export service.

Every administrative section uses this one service and only offers CSV and
genuine Excel XLSX data exports.  Branding and preparation details live on the
Metadata sheet, never in the scan-data columns.  Secret columns (passwords,
tokens, API keys, recovery secrets) are never selected or exported.
"""
from __future__ import annotations

from datetime import datetime, timezone

from database.db import get_db

ADMIN_FORMATS = ("xlsx", "csv")

# Section -> allowed views.  ``overview`` is always available.
SECTION_VIEWS = {
    "users": (
        "overview", "all", "pending", "approved", "rejected", "blocked",
        "suspended", "admins", "permissions",
    ),
    "sources": (
        "overview", "sources", "imported", "discovered", "status", "history",
    ),
    "scans": (
        "overview", "host_scans", "image_scans", "discovery", "websocket",
        "port_scans", "failed", "cancelled", "workers",
    ),
    "reports": (
        "overview", "reports", "statistics", "activity", "report_history",
        "export_history",
    ),
    "invoices": (
        "overview", "all", "paid", "pending", "overdue", "payments",
    ),
    "system": (
        "overview", "config", "security", "providers", "notifications",
        "maintenance", "database", "backup", "retention", "app",
    ),
    "audit": (
        "overview", "events", "admin", "security", "access", "exports",
    ),
}

# Explicit, non-secret column lists.  Nothing here may contain credentials.
_COLUMNS = {
    "users": ("id", "telegram_id", "username", "display_name", "state",
              "created_at", "updated_at", "last_activity", "approved_at",
              "rejected_reason", "suspended_reason", "blocked_reason"),
    "administrators": ("id", "telegram_id", "is_primary_owner",
                       "is_backup_owner", "permissions", "role", "active",
                       "appointed_at", "removed_at"),
    "sources": ("registry_number", "host", "resolved_ip", "http_status",
                "server_tech", "discovery_source", "status", "confidence",
                "submitted_by", "submitted_at", "first_discovered",
                "last_verified", "verification_status"),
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


async def _fetch(table, where="", params=(), limit=2000):
    db = await get_db()
    columns = _COLUMNS.get(table)
    if not columns:
        return [], []
    try:
        cur = await db.conn.execute(
            "PRAGMA table_info(%s)" % table,
        )
        existing = {row[1] for row in await cur.fetchall()}
        selected = [c for c in columns if c in existing]
    except Exception:
        selected = list(columns)
    if not selected:
        return [], []
    sql = "SELECT %s FROM %s" % (", ".join(selected), table)
    if where:
        sql += " WHERE " + where
    sql += " ORDER BY rowid DESC LIMIT ?"
    try:
        rows = await db.fetchall(sql, tuple(params) + (limit,))
    except Exception:
        return selected, []
    return selected, _safe_rows(rows)


def _as_table(columns, rows):
    data = []
    for row in rows:
        data.append([row.get(column) for column in columns])
    return columns, data


async def _users_view(view):
    state_map = {
        "pending": "PENDING", "approved": "APPROVED", "rejected": "REJECTED",
        "blocked": "BLOCKED", "suspended": "SUSPENDED",
    }
    if view == "admins":
        columns, rows = await _fetch("administrators")
        return [("👑 Administrator Accounts", *_as_table(columns, rows))]
    if view == "permissions":
        columns, rows = await _fetch("administrators")
        keep = [c for c in ("telegram_id", "is_primary_owner",
                            "is_backup_owner", "permissions", "role",
                            "active") if c in columns]
        return [("🔐 Permissions", *_as_table(keep, rows))]
    if view in state_map:
        columns, rows = await _fetch("users", "state=?", (state_map[view],))
        return [("👥 %s Users" % state_map[view], *_as_table(columns, rows))]
    columns, rows = await _fetch("users")
    return [("👥 All Users", *_as_table(columns, rows))]


async def _sources_view(view):
    if view == "imported":
        columns, rows = await _fetch("import_records")
        return [("📥 Imported Records", *_as_table(columns, rows))]
    if view == "history":
        columns, rows = await _fetch("registry_history")
        return [("📜 Source History", *_as_table(columns, rows))]
    source_columns, source_rows = await _fetch("registry_entries")
    sheets = [("🗄️ Sources", *_as_table(source_columns, source_rows))]
    sheets.append(("🛰️ Discovered Hosts", *_as_table(source_columns, source_rows)))
    sheets.append(("📊 Source Status", "Status", "Count", "Rows"))
    status_counts = {}
    for row in source_rows:
        key = str(row.get("status") or "UNKNOWN")
        status_counts[key] = status_counts.get(key, 0) + 1
    sheets[-1] = ("📊 Source Status", ["Status", "Count"])
    sheets[-1] = (sheets[-1][0], ["Status", "Count"],
                  [[key, count] for key, count in sorted(status_counts.items())])
    return sheets


async def _scans_view(view):
    type_map = {
        "host_scans": ("HOST_SCAN", None),
        "discovery": ("DISCOVERY", None),
        "websocket": ("WS_TEST", None),
        "port_scans": ("PORT_SCAN", None),
    }
    if view in type_map:
        scan_type, _ = type_map[view]
        columns, rows = await _fetch("scan_jobs", "scan_type=?", (scan_type,))
        title = {
            "host_scans": "🌐 Host Scans", "discovery": "🔎 Subdomain Discovery",
            "websocket": "🔌 WebSocket Tests", "port_scans": "🚪 Port Scans",
        }[view]
        return [(title, *_as_table(columns, rows))]
    if view == "image_scans":
        columns, rows = await _fetch("image_scans")
        return [("🖼️ Image Scans", *_as_table(columns, rows))]
    if view == "failed":
        columns, rows = await _fetch("scan_jobs", "status IN ('FAILED','ERROR')")
        return [("❌ Failed Scans", *_as_table(columns, rows))]
    if view == "cancelled":
        columns, rows = await _fetch("scan_jobs", "status='CANCELLED'")
        return [("⛔ Cancelled Scans", *_as_table(columns, rows))]
    if view == "workers":
        columns, rows = await _fetch("workers")
        return [("⚙️ Worker Status", *_as_table(columns, rows))]
    columns, rows = await _fetch("scan_jobs")
    return [("🔍 All Scans", *_as_table(columns, rows))]


async def _reports_view(view):
    if view == "report_history":
        columns, rows = await _fetch("report_records")
        return [("📄 Report Generation History", *_as_table(columns, rows))]
    if view == "export_history":
        columns, rows = await _fetch("export_records")
        return [("📤 Export History", *_as_table(columns, rows))]
    if view == "statistics":
        columns, rows = await _fetch("scan_jobs")
        counts = {}
        for row in rows:
            key = str(row.get("status") or "UNKNOWN")
            counts[key] = counts.get(key, 0) + 1
        return [("📊 Statistics", ["Status", "Count"],
                 [[key, count] for key, count in sorted(counts.items())])]
    if view == "activity":
        user_columns, user_rows = await _fetch("users")
        return [("👥 User Activity", *_as_table(user_columns, user_rows))]
    report_columns, report_rows = await _fetch("report_records")
    scan_columns, scan_rows = await _fetch("scan_jobs")
    return [
        ("📄 Reports", *_as_table(report_columns, report_rows)),
        ("🔍 Scans", *_as_table(scan_columns, scan_rows)),
    ]


async def _invoices_view(view):
    status_map = {"paid": "PAID", "pending": "PENDING", "overdue": "OVERDUE"}
    if view == "payments":
        columns, rows = await _fetch("invoice_payments")
        return [("💳 Payment Records", *_as_table(columns, rows))]
    if view in status_map:
        columns, rows = await _fetch("invoices", "status=?", (status_map[view],))
        return [("🧾 %s Invoices" % status_map[view], *_as_table(columns, rows))]
    columns, rows = await _fetch("invoices")
    return [("🧾 All Invoices", *_as_table(columns, rows))]


async def _system_view(view):
    if view == "config":
        columns, rows = await _fetch("system_settings")
        return [("⚙️ General Configuration", *_as_table(columns, rows))]
    if view == "providers":
        columns, rows = await _fetch("provider_config")
        return [("🔗 Provider Integrations", *_as_table(columns, rows))]
    if view == "notifications":
        columns, rows = await _fetch("notification_policies")
        return [("🔔 Notification Management", *_as_table(columns, rows))]
    if view == "database":
        columns, rows = await _fetch("system_settings")
        return [("🗄️ Database Management", *_as_table(columns, rows))]
    if view == "backup":
        columns, rows = await _fetch("backups")
        return [("💾 Backup and Recovery", *_as_table(columns, rows))]
    if view == "retention":
        columns, rows = await _fetch("retention_policies")
        return [("🗄️ Data Retention", *_as_table(columns, rows))]
    if view == "maintenance":
        columns, rows = await _fetch("operation_failures")
        return [("🛠️ Maintenance", *_as_table(columns, rows))]
    columns, rows = await _fetch("system_settings")
    return [("ℹ️ Application Information", *_as_table(columns, rows))]


async def _audit_view(view):
    where = {
        "admin": "action LIKE 'admin%' OR action LIKE '%admin%'",
        "security": "severity IN ('WARNING','ERROR','CRITICAL') OR action LIKE '%security%' OR action LIKE '%lockdown%'",
        "access": "action LIKE '%approve%' OR action LIKE '%reject%' OR action LIKE '%block%' OR action LIKE '%suspend%' OR action LIKE '%permission%'",
        "exports": "action LIKE '%export%' OR action LIKE '%report_generated%'",
    }.get(view)
    columns, rows = await _fetch("audit_logs", where or "")
    title = {
        "events": "📜 All Events", "admin": "👑 Administrator Actions",
        "security": "🔐 Security Events", "access": "👥 Access Changes",
        "exports": "📤 Export History",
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


async def collect_admin_data(section, view):
    """Return ``[(sheet_title, headers, rows)]`` for one admin view."""
    section = str(section or "").strip().lower()
    view = str(view or "overview").strip().lower()
    if section not in _BUILDERS:
        raise ValueError("Unsupported administrative section.")
    if view not in SECTION_VIEWS[section]:
        raise ValueError("Unsupported administrative view.")
    sheets = await _BUILDERS[section](view)
    # Every workbook starts with an Overview sheet carrying real counts.
    overview = [("🏷️ Field", "Value")]
    overview.append(("Section", section.title()))
    overview.append(("View", view.title()))
    overview.append(("Generated at", datetime.now(timezone.utc).isoformat()))
    overview.append(("Worksheets", len(sheets)))
    for title, headers, rows in sheets:
        overview.append(("📄 %s" % title, len(rows)))
    return [("📊 Overview", ["🏷️ Field", "Value"], overview[1:])] + list(sheets)


async def build_admin_export(section, view, fmt, owner=None, generated_at=None):
    """Build one admin CSV or XLSX export.  Raises ValueError for any other format."""
    fmt = str(fmt or "").lower()
    if fmt not in ADMIN_FORMATS:
        raise ValueError("Admin Panel exports support only Excel XLSX and CSV.")
    sheets = await collect_admin_data(section, view)
    title = "Admin Panel · %s · %s" % (str(section).title(), str(view).title())
    meta = [("Section", section), ("View", view),
            ("Generated at", generated_at or datetime.now(timezone.utc).isoformat())]
    if fmt == "xlsx":
        from reports.xlsx_report import admin_xlsx
        doc = admin_xlsx(sheets, title, owner=owner, generated_at=generated_at,
                         report_meta=meta)
    else:
        from reports.csv_report import branded_csv
        # CSV is one structured table.  Include the view name when one sheet.
        primary = next((item for item in sheets if item[1] != ["🏷️ Field", "Value"]),
                       sheets[-1])
        doc = branded_csv(
            [primary], owner=owner, report_type=title,
            generated_at=generated_at, report_meta=meta,
        )
    filename = "admin-%s-%s.%s" % (section, view, fmt)
    return doc, filename
