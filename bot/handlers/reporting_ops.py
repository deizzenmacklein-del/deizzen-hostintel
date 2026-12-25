"""Admin Features 05 — Reporting & Analytics.

Real database metrics, report archive, report generation, image & visual
evidence gallery, templates, export records and scheduled reports.
"""
from bot.ui.emoji import get as _emoji_get
import json
import logging
from datetime import datetime, timedelta, timezone

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot import evidence as evidence_store
from bot.keyboards.admin_kb import (
    feature_section_menu, submenu_kb, admin_export_items, admin_export_row,
)
from bot.operations import new_id, record_failure
from bot.ui import design
from bot.ui.formatting import render
from database.db import get_db, now_iso
from security.audit import log_audit
from security.auth import PERM_REPORTS, has_permission, is_admin, is_primary_owner

logger = logging.getLogger(__name__)

RANGES = {"all": ("All time", None), "today": ("Today", 1),
          "7d": ("Last 7 days", 7), "30d": ("Last 30 days", 30)}

TEMPLATE_SECTION_CHOICES = [
    ("overview", "Overview"), ("dns", "DNS"), ("ip", "IP & Hosting"),
    ("http", "HTTP / HTTPS"), ("tls", "TLS"), ("ports", "Ports"),
    ("security", "Security"), ("evidence", "Evidence"),
]

DEFAULT_TEMPLATE = {
    "title": "DEIZZEN HOSTINTEL Report",
    "branding": True,
    "layout": "detailed",
    "sections": ["overview", "dns", "ip", "http", "tls", "ports", "security", "evidence"],
    "tables": True,
    "evidence_images": False,
    "captions": True,
    "timestamps": True,
    "references": True,
    "footer": (_emoji_get('ui.powered_deizzen_001_30ab6b', '⚡') + " POWERED BY DEIZZEN 001"),
    "contact": "Telegram @deizzen · WhatsApp @deizzen001 · Phone 011 448 9522",
}


async def _screen(q, text, markup=None):
    from bot.handlers.callbacks import replace_screen
    await replace_screen(q, render(text), markup=markup)


def _cutoff(range_key):
    label, days = RANGES.get(str(range_key or "all"), RANGES["all"])
    if not days:
        return label, None
    return label, (datetime.now(timezone.utc) - timedelta(days=days - 1)).date().isoformat()


def _count(db, sql, params=()):
    return db.fetchone(sql, params)


async def _one(db, sql, params=()):
    row = await db.fetchone(sql, params)
    return int((row or {}).get("c") or 0)


async def metrics(range_key="all"):
    db = await get_db()
    label, cutoff = _cutoff(range_key)
    where_scan = ""
    params_scan = []
    if cutoff:
        where_scan = " WHERE created_at >= ?"
        params_scan = [cutoff]
    where_img = ""
    params_img = []
    if cutoff:
        where_img = " WHERE created_at >= ?"
        params_img = [cutoff]
    scans_by_type = await db.fetchall(
        "SELECT scan_type, COUNT(*) c FROM scan_jobs" + where_scan + " GROUP BY scan_type",
        tuple(params_scan),
    )
    return {
        "range": label, "range_key": range_key, "cutoff": cutoff,
        "total_scans": await _one(db, "SELECT COUNT(*) c FROM scan_jobs" + where_scan, tuple(params_scan)),
        "scans_by_type": {r["scan_type"]: int(r["c"] or 0) for r in scans_by_type},
        "successful_scans": await _one(db, "SELECT COUNT(*) c FROM scan_jobs" + (
            (where_scan + " AND") if where_scan else " WHERE"
        ) + " status IN ('COMPLETED','SUCCESS','PARTIAL')", tuple(params_scan)),
        "failed_scans": await _one(db, "SELECT COUNT(*) c FROM scan_jobs" + (
            (where_scan + " AND") if where_scan else " WHERE"
        ) + " status IN ('FAILED','ERROR')", tuple(params_scan)),
        "cancelled_scans": await _one(db, "SELECT COUNT(*) c FROM scan_jobs" + (
            (where_scan + " AND") if where_scan else " WHERE"
        ) + " status='CANCELLED'", tuple(params_scan)),
        "discoveries": await _one(db, "SELECT COUNT(*) c FROM scan_jobs" + (
            (where_scan + " AND") if where_scan else " WHERE"
        ) + " scan_type='DISCOVERY'", tuple(params_scan)),
        "image_scans": await _one(db, "SELECT COUNT(*) c FROM image_scans" + where_img, tuple(params_img)),
        "websocket_tests": await _one(db, "SELECT COUNT(*) c FROM scan_jobs" + (
            (where_scan + " AND") if where_scan else " WHERE"
        ) + " scan_type='WS_TEST'", tuple(params_scan)),
        "reports_generated": await _one(db, "SELECT COUNT(*) c FROM report_records" + where_scan, tuple(params_scan)),
        "report_failures": await _one(db, "SELECT COUNT(*) c FROM report_records" + (
            (where_scan + " AND") if where_scan else " WHERE"
        ) + " status='FAILED'", tuple(params_scan)),
        "active_users": await _one(db, "SELECT COUNT(DISTINCT user_telegram_id) c FROM scan_jobs" + where_scan, tuple(params_scan)),
        "source_activity": await _one(
            db,
            "SELECT COUNT(*) c FROM registry_entries"
            + (" WHERE first_discovered >= ?" if cutoff else ""),
            tuple(params_scan),
        ),
    }


async def dashboard(q, tg_id, range_key="all"):
    from bot.ui.emoji import get as emoji_get
    if str(range_key or "").startswith("range:"):
        range_key = range_key.split(":", 1)[1]
    if range_key not in RANGES:
        range_key = "all"
    m = await metrics(range_key)
    lines = [
        design.admin_signature("Reporting & Analytics")[0], design.ADMIN_RULE,
        design.display("REPORTING & ANALYTICS"), "",
        design.field("Date range", m["range"]),
        design.field("Total scans", m["total_scans"]),
    ]
    for kind, count in sorted(m["scans_by_type"].items()):
        lines.append(design.field("Scans · %s" % kind, count))
    lines += [
        design.field("Successful scans", m["successful_scans"]),
        design.field("Failed scans", m["failed_scans"]),
        design.field("Cancelled scans", m["cancelled_scans"]),
        design.field("Subdomain discoveries", m["discoveries"]),
        design.field("Image scans", m["image_scans"]),
        design.field("WebSocket tests", m["websocket_tests"]),
        design.field("Reports generated", m["reports_generated"]),
        design.field("Report generation failures", m["report_failures"]),
        design.field("Active users", m["active_users"]),
        design.field("Source registry activity", m["source_activity"]),
        "",
        design.note("Every value is calculated from stored database records."),
    ]
    markup = feature_section_menu("reports", [
        ("%s Analytics Dashboard" % emoji_get("reports.analytics", (_emoji_get('ui.glyph_bar_chart_f63294', '📊'))), "admin:rep:analytics:%s" % range_key),
        ("%s Scan Statistics" % emoji_get("reports.scans", (_emoji_get('ui.glyph_input_symbol_for_numbers_53fc8d', '🔢'))), "admin:rep:scans:%s" % range_key),
        ("%s User Activity Analytics" % emoji_get("reports.users", (_emoji_get('ui.glyph_busts_in_silhouette_b5848e', '👥'))), "admin:rep:users:%s" % range_key),
        ("%s Source & Discovery Analytics" % emoji_get("reports.sources", (_emoji_get('ui.glyph_satellite_5fbd2b', '🛰️'))), "admin:rep:sources:%s" % range_key),
        ("%s Report Archive" % emoji_get("reports.archive", (_emoji_get('ui.glyph_file_cabinet_a0d1e7', '🗄️'))), "admin:rep:archive:1"),
        ("%s Report Generation" % emoji_get("reports.generate", (_emoji_get('ui.glyph_page_facing_up_c898d4', '📄'))), "admin:rep:generate"),
        ("%s Image & Visual Evidence" % emoji_get("reports.evidence", (_emoji_get('ui.glyph_frame_with_picture_91a642', '🖼️'))), "admin:rep:evidence:1"),
        ("%s Report Templates" % emoji_get("reports.templates", (_emoji_get('ui.glyph_clipboard_acb0f4', '📋'))), "admin:rep:templates"),
        ("%s Export Management" % emoji_get("reports.exports", (_emoji_get('ui.glyph_outbox_tray_c96c4f', '📤'))), "admin:rep:exports:1"),
        ("%s Scheduled Reports" % emoji_get("reports.schedules", (_emoji_get('ui.glyph_spiral_calendar_pad_07d246', '🗓️'))), "admin:rep:schedules"),
        *admin_export_items("reports", "analytics", range_key=range_key),
    ])
    range_row = [
        InlineKeyboardButton(
            ((_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅') + " ") if key == range_key else "") + label,
            callback_data="admin:rep:home:%s" % key,
        ) for key, (label, _days) in RANGES.items()
    ]
    markup = InlineKeyboardMarkup([range_row] + list(markup.inline_keyboard))
    await _screen(q, "\n".join(lines), markup)


async def analytics(q, tg_id, range_key="all"):
    # Dedicated time-series style summary using actual aggregated rows.
    m = await metrics(range_key)
    db = await get_db()
    days = {}
    for i in range(6, -1, -1):
        day = (datetime.now(timezone.utc) - timedelta(days=i)).date().isoformat()
        days[day] = {
            "scans": await _one(db, "SELECT COUNT(*) c FROM scan_jobs WHERE substr(created_at,1,10)=?", (day,)),
            "images": await _one(db, "SELECT COUNT(*) c FROM image_scans WHERE substr(created_at,1,10)=?", (day,)),
            "reports": await _one(db, "SELECT COUNT(*) c FROM report_records WHERE substr(created_at,1,10)=?", (day,)),
        }
    lines = [
        design.admin_signature("Analytics Dashboard")[0], design.ADMIN_RULE,
        design.display("ANALYTICS DASHBOARD"), "",
        design.field("Range", m["range"]),
        design.field("Scans", m["total_scans"]),
        design.field("Success rate", "%d%%" % (
            round(m["successful_scans"] / m["total_scans"] * 100) if m["total_scans"] else 0
        )),
        "",
        design.category((_emoji_get('ui.glyph_calendar_200ef7', '📅')), "Last 7 Days"),
    ]
    for day, values in days.items():
        lines.append(design.bullet("%s · scans %d · images %d · reports %d" % (
            day, values["scans"], values["images"], values["reports"],
        )))
    await _screen(q, "\n".join(lines), feature_section_menu("reports", [
        ((_emoji_get('ui.scan_statistics_cf92c9', '🔢') + " Scan Statistics"), "admin:rep:scans:%s" % range_key),
        ((_emoji_get('ui.user_activity_analytics_98e82d', '👥') + " User Activity Analytics"), "admin:rep:users:%s" % range_key),
        ((_emoji_get('ui.report_archive_569898', '🗄️') + " Report Archive"), "admin:rep:archive:1"),
        *admin_export_items("reports", "analytics", range_key=range_key),
    ]))


async def scan_statistics(q, tg_id, range_key="all"):
    label, cutoff = _cutoff(range_key)
    db = await get_db()
    lines = [
        design.admin_signature("Scan Statistics")[0], design.ADMIN_RULE,
        design.display("SCAN STATISTICS"), "",
        design.field("Range", label), "",
    ]
    for kind in ("HOST_SCAN", "DISCOVERY", "IMAGE_SCAN", "WS_TEST", "PORT_SCAN", "SNI_SCAN"):
        if kind == "IMAGE_SCAN":
            where = " WHERE created_at >= ?" if cutoff else ""
            params = (cutoff,) if cutoff else ()
            total = await _one(db, "SELECT COUNT(*) c FROM image_scans" + where, params)
            completed = await _one(db, "SELECT COUNT(*) c FROM image_scans" + (
                (where + " AND") if where else " WHERE"
            ) + " status IN ('COMPLETED','PARTIAL')", params)
            failed = await _one(db, "SELECT COUNT(*) c FROM image_scans" + (
                (where + " AND") if where else " WHERE"
            ) + " status='FAILED'", params)
            cancelled = await _one(db, "SELECT COUNT(*) c FROM image_scans" + (
                (where + " AND") if where else " WHERE"
            ) + " status='CANCELLED'", params)
        else:
            where = " WHERE scan_type=?" + (" AND created_at >= ?" if cutoff else "")
            params = (kind,) + ((cutoff,) if cutoff else ())
            total = await _one(db, "SELECT COUNT(*) c FROM scan_jobs" + where, params)
            completed = await _one(db, "SELECT COUNT(*) c FROM scan_jobs" + where +
                                   " AND status IN ('COMPLETED','SUCCESS','PARTIAL')", params)
            failed = await _one(db, "SELECT COUNT(*) c FROM scan_jobs" + where +
                                " AND status IN ('FAILED','ERROR')", params)
            cancelled = await _one(db, "SELECT COUNT(*) c FROM scan_jobs" + where +
                                   " AND status='CANCELLED'", params)
        lines.append(design.category((_emoji_get('ui.glyph_input_symbol_for_numbers_53fc8d', '🔢')), kind))
        lines.append(design.field("Total", total))
        lines.append(design.field("Completed", completed))
        lines.append(design.field("Failed", failed))
        lines.append(design.field("Cancelled", cancelled))
    bulk = await db.fetchall("SELECT status, COUNT(*) c FROM bulk_operations GROUP BY status")
    lines += ["", design.category((_emoji_get('ui.glyph_package_221887', '📦')), "Bulk Operations")]
    if bulk:
        for row in bulk:
            lines.append(design.bullet("%s: %s" % (row["status"], row["c"])))
    else:
        lines.append(design.note("No bulk operations recorded."))
    await _screen(q, "\n".join(lines), feature_section_menu("reports", [
        ((_emoji_get('ui.user_activity_analytics_98e82d', '👥') + " User Activity Analytics"), "admin:rep:users:%s" % range_key),
        ((_emoji_get('ui.analytics_dashboard_7e2b4d', '📊') + " Analytics Dashboard"), "admin:rep:analytics:%s" % range_key),
        *admin_export_items("reports", "statistics", range_key=range_key),
    ]))


async def user_analytics(q, tg_id, range_key="all"):
    label, cutoff = _cutoff(range_key)
    db = await get_db()
    where = " WHERE j.created_at >= ?" if cutoff else ""
    params = [cutoff] if cutoff else []
    rows = await db.fetchall(
        "SELECT j.user_telegram_id, u.username, u.state, COUNT(*) scans, "
        "SUM(CASE WHEN j.status IN ('COMPLETED','SUCCESS','PARTIAL') THEN 1 ELSE 0 END) completed "
        "FROM scan_jobs j LEFT JOIN users u ON u.telegram_id=j.user_telegram_id" +
        where + " GROUP BY j.user_telegram_id ORDER BY scans DESC LIMIT 30",
        tuple(params),
    )
    lines = [
        design.admin_signature("User Activity Analytics")[0], design.ADMIN_RULE,
        design.display("USER ACTIVITY ANALYTICS"), "",
        design.field("Range", label),
        design.note("Aggregate activity only. Private content is not exposed."), "",
    ]
    if not rows:
        lines.append(design.note("No scan activity in this range."))
    for row in rows:
        reports = await _one(db, "SELECT COUNT(*) c FROM scan_jobs WHERE user_telegram_id=? "
                                 "AND status IN ('COMPLETED','PARTIAL')", (row["user_telegram_id"],))
        lines.append(design.bullet("user %s · @%s · %s · scans %s · completed %s · reports %s" % (
            row["user_telegram_id"], row.get("username") or "-", row.get("state") or "-",
            row["scans"], row["completed"], reports,
        )))
    await _screen(q, "\n".join(lines), feature_section_menu("reports", [
        ((_emoji_get('ui.scan_statistics_cf92c9', '🔢') + " Scan Statistics"), "admin:rep:scans:%s" % range_key),
        ((_emoji_get('ui.report_archive_569898', '🗄️') + " Report Archive"), "admin:rep:archive:1"),
        *admin_export_items("reports", "users", range_key=range_key),
    ]))


async def source_analytics_data(range_key="all"):
    """Shared source analysis used by both the screen and its export."""
    label, cutoff = _cutoff(range_key)
    db = await get_db()

    def _where(column, extra=""):
        clauses = []
        params = []
        if cutoff:
            clauses.append("%s >= ?" % column)
            params.append(cutoff)
        if extra:
            clauses.append(extra)
        return ((" WHERE " + " AND ".join(clauses)) if clauses else "", tuple(params))

    async def _count(table, column, extra=""):
        where, params = _where(column, extra)
        return await _one(db, "SELECT COUNT(*) c FROM %s%s" % (table, where), params)

    import_where, import_params = _where("created_at")
    total_sources = await _count("registry_entries", "first_discovered")
    verified = await _count("registry_entries", "first_discovered", "verification_status='VERIFIED'")
    unverified = await _count("registry_entries", "first_discovered", "verification_status='UNVERIFIED'")
    rejected = await _count(
        "registry_entries", "first_discovered",
        "(verification_status='REJECTED' OR status='REJECTED')",
    )
    discovery_where, discovery_params = _where("discovered_at")
    discovered = await _count("discovered_hosts", "discovered_at")
    discovered_unique = await _one(
        db,
        "SELECT COUNT(DISTINCT host) c FROM discovered_hosts" + discovery_where,
        discovery_params,
    )
    imports = await _count("import_records", "created_at")
    import_items = await _one(
        db, "SELECT COUNT(*) c FROM import_items" + import_where, import_params,
    )
    imports_ok = await _count("import_items", "created_at", "validation_status='VALID'")
    import_dup = await _count("import_items", "created_at", "validation_status='DUPLICATE'")
    if cutoff:
        from bot.handlers.source_registry import (
            detect_duplicates, dismissed_duplicate_pairs,
        )
        rows = await db.fetchall(
            "SELECT * FROM registry_entries WHERE first_discovered >= ?", (cutoff,),
        )
        groups = detect_duplicates(
            rows, dismissed_keys=await dismissed_duplicate_pairs(),
        )
        duplicates = len(groups)
    else:
        from bot.handlers.source_registry import source_stats
        duplicates = (await source_stats())["duplicates"]
    outcomes = await db.fetchall(
        "SELECT classification, COUNT(*) c FROM discovered_hosts"
        + discovery_where + " GROUP BY classification ORDER BY c DESC LIMIT 20",
        discovery_params,
    )
    return {
        "label": label, "range_key": range_key,
        "total_sources": int(total_sources),
        "verified": int(verified), "unverified": int(unverified),
        "rejected": int(rejected), "duplicates": int(duplicates),
        "discovered": int(discovered),
        "discovered_unique": int(discovered_unique),
        "imports": int(imports), "import_items": int(import_items),
        "imports_ok": int(imports_ok),
        "imports_rejected": int(import_items) - int(imports_ok) - int(import_dup),
        "outcomes": [
            [row.get("classification") or "UNKNOWN", int(row.get("c") or 0)]
            for row in outcomes
        ],
    }


async def source_analytics(q, tg_id, range_key="all"):
    data = await source_analytics_data(range_key)
    lines = [
        design.admin_signature("Source & Discovery Analytics")[0], design.ADMIN_RULE,
        design.display("SOURCE & DISCOVERY ANALYTICS"), "",
        design.field("Date range", data["label"]),
        design.field("Sources registered", data["total_sources"]),
        design.field("Sources verified", data["verified"]),
        design.field("Sources unverified", data["unverified"]),
        design.field("Sources rejected", data["rejected"]),
        design.field("Duplicate records", data["duplicates"]),
        design.field("Discovery observations", data["discovered"]),
        design.field("Unique discovered hosts", data["discovered_unique"]),
        design.field("Imports", data["imports"]),
        design.field("Import items", data["import_items"]),
        design.field("Accepted import items", data["imports_ok"]),
        design.field("Rejected import items", data["imports_rejected"]),
        "",
        design.category((_emoji_get('ui.glyph_card_index_dividers_e82c39', '🗂️')), "Discovery Outcomes"),
    ]
    if data["outcomes"]:
        for classification, count in data["outcomes"]:
            lines.append(design.bullet("%s: %s" % (classification, count)))
    else:
        lines.append(design.note("No discovery outcomes stored."))
    await _screen(q, "\n".join(lines), feature_section_menu("reports", [
        ((_emoji_get('ui.report_archive_569898', '🗄️') + " Report Archive"), "admin:rep:archive:1"),
        ((_emoji_get('ui.analytics_dashboard_7e2b4d', '📊') + " Analytics Dashboard"), "admin:rep:home:%s" % range_key),
        *admin_export_items("reports", "sources", range_key=range_key),
    ]))


async def report_archive(q, tg_id, page=1):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    per_page = 6
    # Build archive from the shared bounded archive helper so the screen and
    # export show identical records and truncation information.
    from reports.admin_export import collect_archive
    data = await collect_archive()
    items = data["items"]
    total = len(items)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    shown = items[(page - 1) * per_page:page * per_page]
    lines = [
        design.admin_signature("Report Archive")[0], design.ADMIN_RULE,
        design.display("REPORT ARCHIVE"), "",
        design.field("Records", "%d · page %d/%d" % (total, page, pages)),
    ]
    if data["truncated_any"]:
        lines.append(design.warning(data["limit_message"]))
    lines.append("")
    kb = []
    for item in shown:
        glyph, _ = design.status_word(item["status"])
        lines.append(design.bullet("%s %s · %s · %s" % (
            glyph, item["report_id"], item["report_type"], item["target"],
        )))
        lines.append(design.note("  ref %s · user %s · %s · %s · %s" % (
            item["reference"] or "-", item["owner"] or "-", item["format"],
            item["status"], str(item["created_at"] or "-")[:16],
        )))
        ref = item.get("reference") or ""
        if item.get("scan") and str(ref).startswith("SCAN-"):
            kb.append([
                InlineKeyboardButton((_emoji_get('reports.csv', '📊') + " CSV"), callback_data="admin:rep:reexport:csv:%s" % ref),
                InlineKeyboardButton((_emoji_get('ui.excel_11eb15', '📗') + " Excel XLSX"), callback_data="admin:rep:reexport:xlsx:%s" % ref),
            ])
        elif str(ref).startswith("IMG-"):
            kb.append([
                InlineKeyboardButton((_emoji_get('reports.csv', '📊') + " CSV"), callback_data="image:export:%s:csv" % ref),
                InlineKeyboardButton((_emoji_get('ui.excel_11eb15', '📗') + " Excel XLSX"), callback_data="image:export:%s:xlsx" % ref),
            ])
    if not shown:
        lines.append(design.note("No archived reports yet."))
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="admin:rep:archive:%d" % (page - 1)))
    if page < pages:
        nav.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="admin:rep:archive:%d" % (page + 1)))
    if nav:
        kb.append(nav)
    kb.append([InlineKeyboardButton((_emoji_get('reports.generate', '📄') + " Generate Report"), callback_data="admin:rep:generate")])
    kb.append(admin_export_row("reports", "archive"))
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


_wizard_states = {}


def _wizard_state(ud, tg_id):
    if isinstance(ud, dict):
        return ud.setdefault("report_wizard", {})
    return _wizard_states.setdefault(tg_id, {})


async def show_generation(q, tg_id, ud=None):
    """Start the guided report workflow at Step 1 (Report type)."""
    state = _wizard_state(ud, tg_id)
    state.clear()
    await _wizard_type_screen(q, tg_id, state)


async def _wizard_type_screen(q, tg_id, state, note=None):
    from reports.generation import REPORT_TYPES
    lines = [
        design.admin_signature("Report Generation")[0], design.ADMIN_RULE,
        design.display("REPORT GENERATION"), "",
        design.note("Guided report workflow · Step 1 of 7 — choose the report type."),
        design.note("Only report types with real stored data are offered."),
    ]
    if note:
        lines.append(design.warning(note))
    kb = []
    order = ["HOST_SCAN", "IMAGE_SCAN", "DISCOVERY", "WS_TEST", "SNI_SCAN", "PORT_SCAN", "CONSOLIDATED"]
    for key in order:
        info = REPORT_TYPES[key]
        lines.append(design.bullet("%s — %s" % (info["label"], ", ".join(label for _k, label in info["sections"][:4]))))
        kb.append([InlineKeyboardButton(
            info["label"], callback_data="admin:rep:wizard:type:%s" % key,
        )])
    kb.append([InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:rep:home:all")])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


async def _wizard_scope_options(report_type):
    from reports.generation import _completed_scans, _completed_images, _plain_host
    options = [("All available data", "all"),
               ("Today", "range:today"), ("Last 7 days", "range:7d"),
               ("Last 30 days", "range:30d")]
    if report_type == "IMAGE_SCAN":
        rows = await _completed_images()
        for row in rows[:5]:
            options.append(("Image %s · %s" % (row.get("image_scan_id"), str(row.get("filename") or "")[:28]),
                            "image:%s" % row.get("image_scan_id")))
        return options
    rows = await _completed_scans(report_type)
    for row in rows[:5]:
        options.append(("Scan %s · %s" % (row.get("job_id"), str(row.get("target") or "")[:28]),
                        "scan:%s" % row.get("job_id")))
    seen_hosts, seen_users = set(), set()
    for row in rows[:60]:
        host = _plain_host(row.get("target"))
        if host and host not in seen_hosts and len(seen_hosts) < 4:
            seen_hosts.add(host)
            options.append(("Source %s" % host[:36], "source:%s" % host))
    for row in rows[:80]:
        uid = row.get("user_telegram_id")
        if uid and uid not in seen_users and len(seen_users) < 4:
            seen_users.add(uid)
            options.append(("User %s" % uid, "user:%s" % uid))
    return options


async def _wizard_scope_screen(q, tg_id, state, note=None):
    from reports.generation import REPORT_TYPES
    report_type = state.get("report_type")
    if report_type not in REPORT_TYPES:
        return await _wizard_type_screen(q, tg_id, state, "Choose a report type first.")
    options = await _wizard_scope_options(report_type)
    state["scope_options"] = options
    lines = [
        design.admin_signature("Report Generation")[0], design.ADMIN_RULE,
        design.display("REPORT SCOPE"), "",
        design.note("Guided report workflow · Step 2 of 7 — choose the report scope."),
        design.field("Report type", REPORT_TYPES[report_type]["label"]),
    ]
    if note:
        lines.append(design.warning(note))
    kb = []
    for index, (label, value) in enumerate(options):
        lines.append(design.bullet(label))
        kb.append([InlineKeyboardButton(label[:60], callback_data="admin:rep:wizard:scope:%d" % index)])
    kb.append([
        InlineKeyboardButton(("%s Back" % _emoji_get("navigation.back", "↩️")), callback_data="admin:rep:wizard:back:type"),
        InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:rep:wizard:cancel"),
    ])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


def _wizard_selected_sections(state):
    from reports.generation import parse_sections
    return parse_sections(state.get("sections"), state.get("report_type"))


async def _wizard_sections_screen(q, tg_id, state, note=None):
    from reports.generation import REPORT_TYPES, section_labels
    report_type = state.get("report_type")
    labels = section_labels(report_type)
    selected = _wizard_selected_sections(state)
    lines = [
        design.admin_signature("Report Generation")[0], design.ADMIN_RULE,
        design.display("REPORT SECTIONS"), "",
        design.note("Guided report workflow · Step 3 of 7 — select report sections."),
        design.field("Report type", REPORT_TYPES[report_type]["label"]),
        design.field("Scope", state.get("scope")),
        design.field("Template sections", ", ".join(labels.get(k, k) for k in selected) or "-"),
    ]
    if note:
        lines.append(design.warning(note))
    kb = []
    for key, _label in REPORT_TYPES[report_type]["sections"]:
        mark = (_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')) if key in selected else (_emoji_get('ui.glyph_white_large_square_5495b3', '⬜'))
        kb.append([InlineKeyboardButton(
            "%s %s" % (mark, labels.get(key, key)),
            callback_data="admin:rep:wizard:sec:%s" % key,
        )])
    kb.append([
        InlineKeyboardButton((_emoji_get('ui.continue_layout_3b76e6', '➡️') + " Continue to Layout"), callback_data="admin:rep:wizard:sections_done"),
    ])
    kb.append([
        InlineKeyboardButton(("%s Back" % _emoji_get("navigation.back", "↩️")), callback_data="admin:rep:wizard:back:scope"),
        InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:rep:wizard:cancel"),
    ])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


async def _wizard_layout_screen(q, tg_id, state):
    from reports.generation import section_labels
    labels = section_labels(state.get("report_type"))
    lines = [
        design.admin_signature("Report Generation")[0], design.ADMIN_RULE,
        design.display("REPORT LAYOUT"), "",
        design.note("Guided report workflow · Step 4 of 7 — choose the layout."),
        design.field("Report type", state.get("report_type")),
        design.field("Scope", state.get("scope")),
        design.field("Sections", ", ".join(labels.get(k, k) for k in _wizard_selected_sections(state))),
        design.field("Current layout", str(state.get("layout") or "detailed").title()),
        "",
        design.note("Compact uses a short presentation. Detailed includes full field rows and references."),
    ]
    kb = [
        [InlineKeyboardButton("▫️ Compact", callback_data="admin:rep:wizard:layout:compact"),
         InlineKeyboardButton((_emoji_get('ui.detailed_2875ef', '🔹') + " Detailed"), callback_data="admin:rep:wizard:layout:detailed")],
        [InlineKeyboardButton(("%s Back" % _emoji_get("navigation.back", "↩️")), callback_data="admin:rep:wizard:back:sections")],
        [InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:rep:wizard:cancel")],
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


async def _wizard_format_screen(q, tg_id, state):
    lines = [
        design.admin_signature("Report Generation")[0], design.ADMIN_RULE,
        design.display("OUTPUT FORMAT"), "",
        design.note("Guided report workflow · Step 5 of 7 — choose the output format."),
        design.field("Report type", state.get("report_type")),
        design.field("Scope", state.get("scope")),
        design.field("Sections", len(_wizard_selected_sections(state))),
        design.field("Layout", str(state.get("layout") or "detailed").title()),
        design.note("Admin Panel exports support genuine Excel XLSX and CSV only."),
    ]
    kb = [
        [InlineKeyboardButton((_emoji_get('reports.csv', '📊') + " CSV"), callback_data="admin:rep:wizard:format:csv"),
         InlineKeyboardButton((_emoji_get('ui.xlsx_0ca926', '📗') + " Excel XLSX"), callback_data="admin:rep:wizard:format:xlsx")],
        [InlineKeyboardButton(("%s Back" % _emoji_get("navigation.back", "↩️")), callback_data="admin:rep:wizard:back:layout")],
        [InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:rep:wizard:cancel")],
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


async def _wizard_preview_screen(q, tg_id, state, note=None):
    from reports.generation import prepare_report
    config = {
        "format": state.get("format") or "pdf",
        "layout": state.get("layout") or "detailed",
        "sections": _wizard_selected_sections(state),
        "template_id": state.get("template_id") or "default",
    }
    try:
        prepared = await prepare_report(state.get("report_type"), state.get("scope") or "all", config)
    except Exception:
        logger.exception("report preview failed")
        lines = [
            design.admin_signature("Report Preview")[0], design.ADMIN_RULE,
            design.display("REPORT PREVIEW"), "",
            design.warning("The report preview could not be prepared. Change the scope or try again later."),
            design.note("No report was generated. Change the scope or cancel."),
        ]
        await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", [
            [InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Choose Scope'), callback_data="admin:rep:wizard:back:scope")],
            [InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:rep:wizard:cancel")],
        ]))
        return None
    template = prepared["template"]
    lines = [
        design.admin_signature("Report Preview")[0], design.ADMIN_RULE,
        design.display("REPORT PREVIEW"), "",
        design.note("Guided report workflow · Step 6 of 7 — review before generation."),
        design.field("Report type", prepared["label"]),
        design.field("Scope", prepared["scope"]),
        design.field("Sections", ", ".join(prepared["section_labels"])),
        design.field("Layout", prepared["layout"].title()),
        design.field("Output format", prepared["format"].upper()),
        design.field("Reference", prepared["reference"]),
        design.field("Target", prepared["target"]),
        design.field("Template", state.get("template_id") or "default"),
        design.field("Template title", template.get("title")),
        design.field("Template layout", template.get("layout")),
        design.field("Unavailable or empty sections",
                    ", ".join(prepared["unavailable"]) or "None"),
        "",
        design.category((_emoji_get('ui.glyph_clipboard_acb0f4', '📋')), "Configuration to apply"),
        design.bullet("Title: %s" % template.get("title")),
        design.bullet("Sections: %s" % ", ".join(prepared["section_labels"])),
        design.bullet("Layout: %s" % prepared["layout"].title()),
        design.bullet("Format: %s" % prepared["format"].upper()),
        design.bullet("Tables: %s · Captions: %s · Timestamps: %s · References: %s" % (
            "ON" if template.get("tables", True) else "OFF",
            "ON" if template.get("captions", True) else "OFF",
            "ON" if template.get("timestamps", True) else "OFF",
            "ON" if template.get("references", True) else "OFF",
        )),
        design.bullet("Evidence images: %s" % ("ON" if template.get("evidence_images") else "OFF")),
    ]
    if note:
        lines.append(design.warning(note))
    lines += ["", design.note("No final file has been generated yet. Confirm to generate and receive it.")]
    kb = [
        [InlineKeyboardButton((_emoji_get('ui.generate_report_b34b97', '✅') + " Generate Report"), callback_data="admin:rep:wizard:confirm")],
        [InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:rep:wizard:cancel")],
        [InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Change Sections'), callback_data="admin:rep:wizard:back:sections"),
         InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Change Format'), callback_data="admin:rep:wizard:back:format")],
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))
    return prepared


async def prefill_generation(q, tg_id, ud, report_type, scope, fmt=None):
    from reports.generation import load_template_config, normalize_report_type, supported_sections, parse_sections
    report_type = normalize_report_type(report_type)
    if not report_type:
        return await show_generation(q, tg_id, ud)
    template = await load_template_config("default")
    selected = parse_sections(template.get("sections"), report_type) or supported_sections(report_type)
    state = _wizard_state(ud, tg_id)
    state.clear()
    state.update({
        "report_type": report_type, "scope": scope,
        "format": (fmt or "xlsx").lower() if (fmt or "xlsx").lower() in ("csv", "xlsx") else "xlsx",
        "layout": template.get("layout") if template.get("layout") in ("compact", "detailed") else "detailed",
        "sections": selected, "template_id": "default",
    })
    await _wizard_sections_screen(q, tg_id, state)


async def handle_wizard_callback(q, tg_id, ud, parts):
    if not await has_permission(tg_id, PERM_REPORTS):
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
            design.warning("Reports permission is required."),
        ]), submenu_kb("admin:sec:reports", []))
        return
    from reports.generation import (
        FORMATS, REPORT_TYPES, load_template_config, normalize_report_type,
        parse_sections, prepare_report, supported_sections,
    )
    state = _wizard_state(ud, tg_id)
    action = parts[3] if len(parts) > 3 else ""
    rest = parts[4:]
    if action == "start":
        state.clear()
        return await _wizard_type_screen(q, tg_id, state)
    if action == "cancel":
        state.clear()
        return await dashboard(q, tg_id, "all")
    if action == "type":
        report_type = normalize_report_type(rest[0] if rest else "")
        if not report_type:
            return await _wizard_type_screen(q, tg_id, state, "Unsupported report type.")
        template = await load_template_config("default")
        selected = parse_sections(template.get("sections"), report_type) or supported_sections(report_type)
        state.clear()
        state.update({
            "report_type": report_type, "scope": None,
            "sections": selected,
            "layout": template.get("layout") if template.get("layout") in ("compact", "detailed") else "detailed",
            "format": "xlsx", "template_id": "default",
        })
        return await _wizard_scope_screen(q, tg_id, state)
    if action == "scope":
        if not state.get("report_type"):
            return await _wizard_type_screen(q, tg_id, state)
        value = ":".join(rest)
        if value.isdigit():
            options = state.get("scope_options") or []
            idx = int(value)
            if 0 <= idx < len(options):
                value = options[idx][1]
            else:
                return await _wizard_scope_screen(q, tg_id, state, "That scope option is no longer available.")
        if not value:
            return await _wizard_scope_screen(q, tg_id, state, "Choose a scope.")
        try:
            await prepare_report(state["report_type"], value, {
                "format": state.get("format") or "pdf",
                "layout": state.get("layout") or "detailed",
                "sections": _wizard_selected_sections(state),
                "template_id": state.get("template_id") or "default",
            })
        except Exception as exc:
            return await _wizard_scope_screen(q, tg_id, state, str(exc)[:240])
        state["scope"] = value
        return await _wizard_sections_screen(q, tg_id, state)
    if action == "sec":
        key = rest[0] if rest else ""
        allowed = supported_sections(state.get("report_type"))
        if key not in allowed:
            return await _wizard_sections_screen(q, tg_id, state, "That section is not available for this report type.")
        selected = _wizard_selected_sections(state)
        if key in selected:
            if len(selected) == 1:
                return await _wizard_sections_screen(q, tg_id, state, "Keep at least one section selected.")
            selected.remove(key)
        else:
            selected.append(key)
        state["sections"] = [s for s in allowed if s in selected]
        return await _wizard_sections_screen(q, tg_id, state)
    if action == "sections_done":
        if not _wizard_selected_sections(state):
            return await _wizard_sections_screen(q, tg_id, state, "Select at least one section.")
        return await _wizard_layout_screen(q, tg_id, state)
    if action == "layout":
        layout = (rest[0] if rest else "").lower()
        if layout not in ("compact", "detailed"):
            return await _wizard_layout_screen(q, tg_id, state)
        state["layout"] = layout
        return await _wizard_format_screen(q, tg_id, state)
    if action == "format":
        fmt = (rest[0] if rest else "").lower()
        # Admin Panel data exports are CSV or genuine Excel XLSX only.
        if fmt not in ("csv", "xlsx"):
            return await _wizard_format_screen(q, tg_id, state)
        state["format"] = fmt
        return await _wizard_preview_screen(q, tg_id, state)
    if action == "preview":
        return await _wizard_preview_screen(q, tg_id, state)
    if action == "back":
        target = rest[0] if rest else "type"
        if target == "type":
            return await _wizard_type_screen(q, tg_id, state)
        if target == "scope":
            return await _wizard_scope_screen(q, tg_id, state)
        if target == "sections":
            return await _wizard_sections_screen(q, tg_id, state)
        if target == "layout":
            return await _wizard_layout_screen(q, tg_id, state)
        if target == "format":
            return await _wizard_format_screen(q, tg_id, state)
        return await _wizard_preview_screen(q, tg_id, state)
    if action == "confirm":
        if not state.get("report_type") or not state.get("scope"):
            return await _wizard_type_screen(q, tg_id, state, "The report configuration is incomplete. Start again.")
        config = {
            "format": state.get("format") or "pdf",
            "layout": state.get("layout") or "detailed",
            "sections": _wizard_selected_sections(state),
            "template_id": state.get("template_id") or "default",
        }
        report_type, scope = state["report_type"], state["scope"]
        # Remove the pending configuration before generation so a repeated or
        # concurrent confirmation callback cannot generate a second file.
        state.clear()
        result = await generation_generate(
            tg_id, report_type, config["format"], scope, config,
        )
        if not result.get("ok"):
            lines = [
                design.admin_signature("Report Generation Failed")[0], design.ADMIN_RULE,
                design.display("REPORT GENERATION FAILED"), "",
                design.field("Reference", scope),
                design.field("Format", config["format"]),
                design.warning(str(result.get("error") or "Generation failed.")[:300]),
                design.note("The failure was recorded in report records, exports and operation failures."),
            ]
            await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", [
                [InlineKeyboardButton((_emoji_get('reports.generate', '📄') + " Generate Another Report"), callback_data="admin:rep:generate")],
                [InlineKeyboardButton((_emoji_get('ui.report_archive_569898', '🗄️') + " Report Archive"), callback_data="admin:rep:archive:1")],
            ]))
            return
        controls = submenu_kb("admin:sec:reports", [
            [InlineKeyboardButton((_emoji_get('reports.generate', '📄') + " Generate Another Report"), callback_data="admin:rep:generate")],
            [InlineKeyboardButton((_emoji_get('ui.report_archive_569898', '🗄️') + " Report Archive"), callback_data="admin:rep:archive:1")],
        ])
        info_lines = [
            design.admin_signature("Report Generated")[0], design.ADMIN_RULE,
            design.display("REPORT GENERATED"), "",
            design.field("Report reference", result["report_id"]),
            design.field("Report type", result["prepared"]["label"]),
            design.field("Format", result["format"].upper()),
            design.field("File name", result["filename"]),
            design.field("Source reference", result["reference"]),
            design.note("The report document follows this notification with action controls attached."),
        ]
        # Notification/report information first, with no controls in front of
        # the file.  The document then carries the action controls itself.
        await _screen(q, "\n".join(info_lines), InlineKeyboardMarkup([]))
        delivery_error = None
        try:
            await q.message.reply_document(
                document=result["doc"], filename=result["filename"],
                reply_markup=controls,
            )
        except TypeError:
            try:
                await q.message.reply_document(
                    document=result["doc"], filename=result["filename"],
                )
                await q.message.reply_text(
                    render("📥 <b>Report File Ready</b>\n📄 Choose the next action below."),
                    parse_mode="HTML", reply_markup=controls,
                )
            except Exception:
                logger.exception("report delivery failed after generation")
                delivery_error = "Telegram did not accept the report file. Try again later."
        except Exception:
            logger.exception("report delivery failed after generation")
            delivery_error = "Telegram did not accept the report file. Try again later."
        if delivery_error:
            await _screen(q, "\n".join(info_lines + [
                design.warning("File delivery failed: %s" % delivery_error),
            ]), controls)
        return
    return await _wizard_type_screen(q, tg_id, state)


def generation_generate(tg_id, report_type, fmt, scope, config, owner_id=None, schedule_id=None):
    from reports.generation import generate_and_record
    return generate_and_record(
        tg_id, report_type, fmt, scope, config,
        owner_id=owner_id, schedule_id=schedule_id,
    )


async def _record_export(tg_id, export_type, fmt, ref, status="COMPLETED",
                         filename=None, size=None, error=None, started=None):
    db = await get_db()
    export_id = new_id("EXP")
    now = now_iso()
    await db.insert("export_records", {
        "export_id": export_id, "export_type": export_type, "format": fmt,
        "requested_by": tg_id, "source_reference": ref, "status": status,
        "filename": filename, "file_size": size, "error": error,
        "created_at": started or now, "finished_at": now,
    })
    return export_id


async def generate_export(q, tg_id, fmt, reference, image=False):
    """Generate and send one archived report using the shared report engine.

    This direct helper is used by archive re-export actions.  The main
    Generate Report screen always uses the guided preview and confirmation
    workflow before this function is called.
    """
    from reports.generation import generate_and_record
    fmt = str(fmt or "xlsx").lower()
    if fmt not in ("csv", "xlsx"):
        fmt = "xlsx"
    db = await get_db()
    if image or str(reference or "").startswith("IMG-"):
        report_type = "IMAGE_SCAN"
        scope = "image:%s" % reference
    else:
        row = await db.fetchone("SELECT scan_type FROM scan_jobs WHERE job_id=?", (reference,))
        report_type = str((row or {}).get("scan_type") or "HOST_SCAN").upper()
        scope = "scan:%s" % reference
    result = await generate_and_record(tg_id, report_type, fmt, scope, {"format": fmt})
    if not result.get("ok"):
        error = str(result.get("error") or "Report generation failed.")
        await _screen(q, "\n".join([
            design.category(design.GLYPH["bad"], "Report Generation Failed"), "",
            design.field("Reference", reference),
            design.field("Format", fmt),
            design.warning(error[:300]),
            design.note("The failure was recorded in report records and Export Management."),
        ]), submenu_kb("admin:sec:reports", [
            [InlineKeyboardButton((_emoji_get('ui.export_management_3e1754', '📤') + " Export Management"), callback_data="admin:rep:exports:1")],
        ]))
        return None, None
    try:
        await q.message.reply_text(
            render("\n".join([
                design.category("📥", "Report File Ready"),
                design.field("File", result["filename"]),
                design.field("Format", result["format"].upper()),
            ])),
            parse_mode="HTML",
        )
    except Exception as e:
        logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
    try:
        await q.message.reply_document(
            document=result["doc"], filename=result["filename"],
            reply_markup=submenu_kb("admin:sec:reports", [
                [InlineKeyboardButton((_emoji_get('ui.export_management_3e1754', '📤') + " Export Management"), callback_data="admin:rep:exports:1")],
            ]),
        )
    except Exception as exc:
        logger.error("report file send failed: %s", exc)
    return result["doc"], result["filename"]


def evidence_filter_payload(query=None, category=None):
    payload = {}
    if query:
        payload["query"] = str(query).strip()
    if category:
        payload["category"] = str(category).strip().upper()
    return json.dumps(payload, sort_keys=True, separators=(",", ":")) if payload else None


def parse_evidence_filter(raw):
    if not raw:
        return None, None
    text = str(raw)
    try:
        parsed = json.loads(text)
    except Exception:
        return text, None
    if isinstance(parsed, dict):
        query = parsed.get("query")
        category = parsed.get("category")
        if query is not None or category is not None:
            return (
                str(query).strip() if query else None,
                str(category).strip().upper() if category else None,
            )
    return text, None


async def evidence_gallery(q, tg_id, page=1, query=None, category=None):
    rows, page, pages, total = await evidence_store.list_evidence(
        page=page, category=category, query=query,
    )
    from reports.admin_export import encode_admin_query
    filters = evidence_filter_payload(query=query, category=category)
    filter_token = encode_admin_query(filters) if filters else None

    def _evidence_cb(page_number):
        callback = "admin:rep:evidence:%d" % page_number
        if filter_token:
            callback += ":%s" % filter_token
        return callback
    stats = await evidence_store.evidence_stats()
    lines = [
        design.admin_signature("Image & Visual Evidence")[0], design.ADMIN_RULE,
        design.display("IMAGE & VISUAL EVIDENCE"), "",
        design.field("Records", "%d · page %d/%d" % (total, page, pages)),
        design.field("Stored image files", stats["stored"]),
        design.field("Metadata only (original not stored)", stats["metadata_only"]),
        design.field("Stored bytes", stats["bytes"]),
    ]
    if query:
        lines.append(design.field("Search", query))
    if category:
        lines.append(design.field("Category", category))
    lines.append("")
    kb = []
    for row in rows:
        mark = (_emoji_get('ui.glyph_frame_with_picture_91a642', '🖼️')) if row.get("file_available") else (_emoji_get('ui.glyph_page_facing_up_c898d4', '📄'))
        lines.append(design.bullet("%s %s · %s · %s" % (
            mark, row.get("evidence_id"), row.get("image_scan_id") or "-",
            row.get("target") or row.get("filename") or "-",
        )))
        lines.append(design.note("  owner %s · %s · %s · %s · file %s" % (
            row.get("owner_telegram_id"), row.get("category"),
            row.get("processing_status"), str(row.get("created_at") or "")[:16],
            "AVAILABLE" if row.get("file_available") else "NOT STORED",
        )))
        kb.append([InlineKeyboardButton(
            "%s %s · %s" % (mark, row.get("evidence_id"), str(row.get("target") or row.get("filename") or "")[:26]),
            callback_data="admin:rep:ev:%s" % row.get("evidence_id"),
        )])
    if not rows:
        lines.append(design.note("No image evidence records found."))
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data=_evidence_cb(page - 1)))
    if page < pages:
        nav.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data=_evidence_cb(page + 1)))
    if nav:
        kb.append(nav)
    kb.append([
        InlineKeyboardButton((_emoji_get('ui.search_evidence_c204a9', '🔍') + " Search Evidence"), callback_data="admin:rep:evsearch"),
        InlineKeyboardButton((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), callback_data=_evidence_cb(page)),
    ])
    kb.append(admin_export_row("reports", "evidence", query=filters))
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


async def evidence_detail(q, tg_id, evidence_id):
    row = await evidence_store.get_evidence(evidence_id)
    if not row:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Evidence Not Found"), "",
            design.warning("No evidence record has that reference."),
        ]), submenu_kb("admin:sec:reports", []))
        return
    available = evidence_store.storage_available(row.get("storage_path"))
    lines = [
        design.admin_signature("Evidence Detail")[0], design.ADMIN_RULE,
        design.display("EVIDENCE DETAIL"), "",
        design.field("Evidence ID", row.get("evidence_id")),
        design.field("Image reference", row.get("image_scan_id") or "-"),
        design.field("Related scan", row.get("scan_reference") or "-"),
        design.field("Related user", row.get("owner_telegram_id")),
        design.field("Target", row.get("target") or "-"),
        design.field("Category", row.get("category")),
        design.field("Captured / uploaded", str(row.get("created_at") or "-")[:19]),
        design.field("Processing status", row.get("processing_status")),
        design.field("Original filename", row.get("filename") or "-"),
        design.field("MIME type", row.get("mime_type") or "-"),
        design.field("Size", row.get("size_bytes") or "-"),
        design.field("Caption", row.get("caption") or "-"),
        design.field("Storage", "AVAILABLE" if available else "ORIGINAL NOT STORED"),
        "",
        design.note(
            "The stored image file is available." if available else
            "The original image was processed temporarily and is not stored. Only metadata and extracted findings are available."
        ),
    ]
    kb = []
    if available:
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.view_image_d93f74', '🖼️') + " View Image"), callback_data="admin:rep:evimg:%s" % row.get("evidence_id"),
        )])
    if row.get("image_scan_id"):
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.open_image_scan_babb27', '🖼️') + " Open Image Scan"), callback_data="image:open:%s" % row.get("image_scan_id"),
        )])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


async def send_evidence_image(q, tg_id, evidence_id):
    row = await evidence_store.get_evidence(evidence_id)
    if not row or not evidence_store.storage_available(row.get("storage_path")):
        await evidence_detail(q, tg_id, evidence_id)
        return
    try:
        with open(row["storage_path"], "rb") as handle:
            data = handle.read()
        await q.message.reply_photo(
            photo=data, caption=row.get("caption") or row.get("filename") or evidence_id,
        )
    except Exception:
        logger.exception("evidence image preview failed")
        await _screen(q, "\n".join([
            design.category(design.GLYPH["warning"], "Image Preview Unavailable"), "",
            design.warning("The image preview could not be delivered. Try again later."),
        ]), submenu_kb("admin:sec:reports", [
            [InlineKeyboardButton((_emoji_get('ui.evidence_detail_a0e4d8', '👁️') + " Evidence Detail"), callback_data="admin:rep:ev:%s" % evidence_id)],
        ]))


async def ensure_template():
    db = await get_db()
    row = await db.fetchone("SELECT * FROM report_templates WHERE template_id='default'")
    if not row:
        now = now_iso()
        await db.insert("report_templates", {
            "template_id": "default", "name": "DEIZZEN HOSTINTEL Default",
            "config_json": json.dumps(DEFAULT_TEMPLATE), "active": 1,
            "updated_by": None, "created_at": now, "updated_at": now,
        })
        row = await db.fetchone("SELECT * FROM report_templates WHERE template_id='default'")
    return row


async def show_templates(q, tg_id):
    row = await ensure_template()
    try:
        config = json.loads(row.get("config_json") or "{}")
    except Exception:
        config = dict(DEFAULT_TEMPLATE)
    lines = [
        design.admin_signature("Report Templates")[0], design.ADMIN_RULE,
        design.display("REPORT TEMPLATES"), "",
        design.field("Template", row.get("name")),
        design.field("Template ID", row.get("template_id")),
        design.field("Active", design.flag(bool(row.get("active")))),
        design.field("Title", config.get("title")),
        design.field("Layout", config.get("layout")),
        design.field("Tables", design.flag(config.get("tables"))),
        design.field("Evidence images", design.flag(config.get("evidence_images"))),
        design.field("Captions", design.flag(config.get("captions"))),
        design.field("Timestamps", design.flag(config.get("timestamps"))),
        design.field("Scan references", design.flag(config.get("references"))),
        design.field("Footer", config.get("footer")),
        design.field("Contact", config.get("contact")),
        "",
        design.field("Sections", ", ".join(config.get("sections") or []) or "None"),
        design.note("Template changes affect the guided preview and generated files."),
    ]
    sec_kb = []
    for key, label in TEMPLATE_SECTION_CHOICES:
        mark = (_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')) if key in (config.get("sections") or []) else (_emoji_get('ui.glyph_white_large_square_5495b3', '⬜'))
        sec_kb.append(InlineKeyboardButton(
            "%s %s" % (mark, label), callback_data="admin:rep:tpl:toggle:section:%s" % key,
        ))
    section_rows = [sec_kb[i:i + 2] for i in range(0, len(sec_kb), 2)]
    kb = [
        [InlineKeyboardButton(
            (_emoji_get('ui.layout_ba7f92', '📐') + " Layout: %s") % str(config.get("layout", "detailed")).title(),
            callback_data="admin:rep:tpl:toggle:layout",
        ), InlineKeyboardButton(
            (_emoji_get('ui.evidence_images_a91599', '🖼️') + " Evidence images: %s") % ("ON" if config.get("evidence_images") else "OFF"),
            callback_data="admin:rep:tpl:toggle:evidence_images",
        )],
        [InlineKeyboardButton(
            (_emoji_get('ui.tables_5927cc', '📋') + " Tables: %s") % ("ON" if config.get("tables") else "OFF"),
            callback_data="admin:rep:tpl:toggle:tables",
        ), InlineKeyboardButton(
            (_emoji_get('ui.captions_a53052', '🏷️') + " Captions: %s") % ("ON" if config.get("captions") else "OFF"),
            callback_data="admin:rep:tpl:toggle:captions",
        )],
        [InlineKeyboardButton(
            (_emoji_get('ui.timestamps_8f84f5', '🕒') + " Timestamps: %s") % ("ON" if config.get("timestamps") else "OFF"),
            callback_data="admin:rep:tpl:toggle:timestamps",
        ), InlineKeyboardButton(
            (_emoji_get('ui.references_120a37', '🆔') + " References: %s") % ("ON" if config.get("references") else "OFF"),
            callback_data="admin:rep:tpl:toggle:references",
        )],
        *section_rows,
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


async def toggle_template_option(q, tg_id, option):
    if not await has_permission(tg_id, PERM_REPORTS):
        return
    valid = {"layout", "evidence_images", "tables", "captions", "timestamps", "references"}
    section_key = None
    if str(option or "").startswith("section:"):
        section_key = option.split(":", 1)[1]
        allowed_sections = [key for key, _label in TEMPLATE_SECTION_CHOICES]
        if section_key not in allowed_sections:
            await show_templates(q, tg_id)
            return
    elif option not in valid:
        await show_templates(q, tg_id)
        return
    row = await ensure_template()
    config = dict(DEFAULT_TEMPLATE)
    try:
        config.update(json.loads(row.get("config_json") or "{}"))
    except Exception as e:
        logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
    if section_key:
        sections = [s for s in (config.get("sections") or []) if s in [k for k, _l in TEMPLATE_SECTION_CHOICES]]
        if section_key in sections:
            if len(sections) == 1:
                await show_templates(q, tg_id)
                return
            sections.remove(section_key)
        else:
            sections.append(section_key)
        config["sections"] = sections
        changed = "sections=%s" % ",".join(sections)
    elif option == "layout":
        config["layout"] = "compact" if config.get("layout") != "compact" else "detailed"
        changed = "layout=%s" % config["layout"]
    else:
        config[option] = not bool(config.get(option))
        changed = "%s=%s" % (option, config.get(option))
    db = await get_db()
    await db.update("report_templates", {
        "config_json": json.dumps(config), "updated_by": tg_id,
        "updated_at": now_iso(),
    }, "template_id='default'")
    await log_audit(tg_id, "report_template_updated", "template", "default", changed)
    await show_templates(q, tg_id)


async def show_exports(q, tg_id, page=1):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    per_page = 10
    total = await _one(db, "SELECT COUNT(*) c FROM export_records")
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT * FROM export_records ORDER BY id DESC LIMIT ? OFFSET ?",
        (per_page, (page - 1) * per_page),
    )
    lines = [
        design.admin_signature("Export Management")[0], design.ADMIN_RULE,
        design.display("EXPORT MANAGEMENT"), "",
        design.field("Exports", "%d · page %d/%d" % (total, page, pages)), "",
    ]
    if not rows:
        lines.append(design.note("No export records yet."))
    for row in rows:
        glyph, _ = design.status_word(row.get("status"))
        lines.append(design.bullet("%s %s · %s · %s · requester %s · %s" % (
            glyph, row.get("export_id"), row.get("export_type"),
            str(row.get("format") or "").upper(), row.get("requested_by"),
            str(row.get("created_at") or "")[:16],
        )))
        lines.append(design.note("  ref %s · %s · file %s%s" % (
            row.get("source_reference") or "-",
            "available" if row.get("filename") and row.get("status") != "FAILED" else "not retained",
            row.get("filename") or "-",
            (" · error: " + str(row.get("error"))) if row.get("error") else "",
        )))
    kb = []
    if page > 1:
        kb.append([InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="admin:rep:exports:%d" % (page - 1))])
    if page < pages:
        kb.append([InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="admin:rep:exports:%d" % (page + 1))])
    kb.append(admin_export_row("reports", "export_history"))
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


async def show_schedules(q, tg_id):
    db = await get_db()
    rows = await db.fetchall("SELECT * FROM scheduled_reports ORDER BY id DESC LIMIT 30")
    lines = [
        design.admin_signature("Scheduled Reports")[0], design.ADMIN_RULE,
        design.display("SCHEDULED REPORTS"), "",
        design.note("The running scheduler claims due occurrences atomically and records each execution."),
        design.note("Overdue occurrences under 24 hours run once after restart. Older overdue occurrences are skipped."),
        "",
    ]
    kb = []
    if not rows:
        lines.append(design.note("No scheduled reports are configured."))
    for row in rows:
        glyph, _ = design.status_word("ACTIVE" if row.get("enabled") else "CANCELLED")
        lines.append(design.bullet("%s %s · %s · %s · %s · scope %s" % (
            glyph, row.get("schedule_id"), row.get("name"),
            row.get("report_type") or "CONSOLIDATED",
            str(row.get("format") or "pdf").upper(), row.get("scope"),
        )))
        lines.append(design.note(
            "  recipients %s · %s at %s (%s) · next %s%s · last %s (%s)%s" % (
                row.get("recipients") or "-", row.get("frequency"),
                row.get("time_of_day") or "09:00", row.get("timezone") or "UTC",
                str(row.get("next_run_at") or "-")[:19],
                (" · retry " + str(row.get("retry_at"))[:19]) if row.get("retry_at") else "",
                str(row.get("last_run_at") or "-")[:19], row.get("last_status") or "-",
                (" · error " + str(row.get("last_error") or "")[:120]) if row.get("last_error") else "",
            )
        ))
        kb.append([
            InlineKeyboardButton(
                (_emoji_get('ui.disable_e80658', '🟢') + " Disable") if row.get("enabled") else (_emoji_get('ui.enable_1833aa', '⚪') + " Enable"),
                callback_data="admin:rep:schedule:toggle:%s" % row.get("schedule_id"),
            ),
            InlineKeyboardButton((_emoji_get('ui.edit_d7a706', '✏️') + " Edit"), callback_data="admin:rep:schedule:edit:%s" % row.get("schedule_id")),
        ])
        kb.append([
            InlineKeyboardButton((_emoji_get('ui.delete_7e639f', '🗑️') + " Delete"), callback_data="admin:rep:schedule:delete:%s" % row.get("schedule_id")),
        ])
    kb.append([InlineKeyboardButton((_emoji_get('ui.add_schedule_50a654', '➕') + " Add Schedule"), callback_data="admin:rep:schedule:add")])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


async def schedule_add_prompt(q):
    lines = [
        design.admin_signature("Add Scheduled Report")[0], design.ADMIN_RULE,
        design.display("ADD SCHEDULED REPORT"), "",
        design.field("Format", "name | report_type | scope | recipients | frequency | format | timezone | time | sections | layout"),
        design.note("Example: Weekly Host | HOST_SCAN | all | 123456,654321 | WEEKLY | pdf | Africa/Nairobi | 09:00 | overview,dns,tls | detailed"),
        design.note("Legacy short form also works: name | scope | recipients | frequency."),
        design.note("Report types: HOST_SCAN, IMAGE_SCAN, DISCOVERY, WS_TEST, SNI_SCAN, PORT_SCAN, CONSOLIDATED."),
        design.note("Scope: all, scan:<id>, image:<id>, source:<host>, user:<id>, range:today, range:7d, range:30d."),
        design.note("Frequency: DAILY, WEEKLY or MONTHLY. Formats: pdf, csv, xlsx. Layout: compact or detailed."),
        design.note("Send /cancel to stop."),
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", [[
        InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:rep:schedules"),
    ]]))


def _validate_scope(scope, report_type):
    from reports.generation import REPORT_TYPES
    value = str(scope or "").strip()
    lower = value.lower()
    if lower in ("all", "today", "7d", "30d"):
        return "all" if lower == "all" else "range:%s" % lower
    allowed = ("scan:", "image:", "source:", "user:", "range:")
    if not lower.startswith(allowed):
        raise ValueError("Scope must be all, scan:<id>, image:<id>, source:<host>, user:<id> or range:<period>.")
    prefix, rest = value.split(":", 1)
    if not rest.strip():
        raise ValueError("Scope reference is required after '%s:'." % prefix)
    if prefix == "scan" and report_type == "IMAGE_SCAN":
        raise ValueError("IMAGE_SCAN schedules use image:<image_scan_id>, not scan:<id>.")
    if prefix == "image" and report_type != "IMAGE_SCAN":
        raise ValueError("An image scope requires report type IMAGE_SCAN.")
    if prefix == "range" and rest.lower() not in ("today", "7d", "30d", "all"):
        raise ValueError("Range scope must use today, 7d, 30d or all.")
    if prefix == "user":
        try:
            int(rest)
        except ValueError:
            raise ValueError("User scope must be a numeric Telegram ID.")
    return value


def _normalize_schedule_payload(raw, existing=None):
    """Parse legacy and full schedule text into a validated row dictionary."""
    from reports.generation import (
        FORMATS, REPORT_TYPES, normalize_report_type,
        parse_sections, supported_sections,
    )
    parts = [p.strip() for p in str(raw or "").split("|")]
    now = datetime.now(timezone.utc)
    if len(parts) == 4 and not normalize_report_type(parts[1]):
        name, scope, recipients_raw, frequency = parts
        report_type = "CONSOLIDATED"
        if str(scope).lower().startswith("scan:"):
            report_type = "HOST_SCAN"
        fmt = "pdf"
        timezone_name = "UTC"
        time_of_day = now.strftime("%H:%M")
        sections = []
        layout = "detailed"
        legacy = True
    elif len(parts) >= 5:
        padded = parts + [""] * (10 - len(parts))
        (name, report_type_raw, scope, recipients_raw, frequency, fmt,
         timezone_name, time_of_day, sections_raw, layout) = padded[:10]
        report_type = normalize_report_type(report_type_raw)
        if not report_type:
            raise ValueError("Unsupported report type: %s" % report_type_raw)
        fmt = (fmt or "pdf").lower()
        timezone_name = timezone_name or "UTC"
        time_of_day = time_of_day or "09:00"
        layout = (layout or "detailed").lower()
        sections = parse_sections(sections_raw, report_type) if sections_raw else []
        legacy = False
    else:
        raise ValueError("Send: name | report_type | scope | recipients | frequency | format | timezone | time | sections | layout")
    if not name:
        raise ValueError("Schedule name is required.")
    if not report_type:
        raise ValueError("Unsupported report type.")
    frequency = str(frequency or "").upper()
    if frequency not in ("DAILY", "WEEKLY", "MONTHLY"):
        raise ValueError("Frequency must be DAILY, WEEKLY or MONTHLY.")
    if fmt not in FORMATS:
        raise ValueError("Format must be pdf, csv or xlsx.")
    scope = _validate_scope(scope, report_type)
    recipients = [r.strip() for r in str(recipients_raw or "").split(",") if r.strip()]
    if not recipients:
        raise ValueError("At least one recipient Telegram ID is required.")
    for r in recipients:
        if not r.lstrip("-").isdigit():
            raise ValueError("Recipients must be numeric Telegram IDs.")
    from zoneinfo import ZoneInfo
    try:
        ZoneInfo(timezone_name)
    except Exception:
        raise ValueError("Invalid timezone: %s" % timezone_name)
    try:
        hh, mm = str(time_of_day).split(":", 1)
        hour, minute = int(hh), int(mm)
        if not (0 <= hour <= 23 and 0 <= minute <= 59):
            raise ValueError
        time_of_day = "%02d:%02d" % (hour, minute)
    except ValueError:
        raise ValueError("Time must use HH:MM (24-hour).")
    if layout not in ("compact", "detailed"):
        raise ValueError("Layout must be compact or detailed.")
    # When no sections are supplied, the report engine uses the active
    # template sections at preview and execution time.
    day_of_week = now.weekday()
    day_of_month = now.day
    if legacy:
        delta = timedelta(days=1 if frequency == "DAILY" else 7 if frequency == "WEEKLY" else 30)
        next_run_at = (now + delta).isoformat()
    else:
        next_run_at = None
    return {
        "name": name[:120], "report_type": report_type, "scope": scope[:120],
        "recipients": ",".join(recipients), "frequency": frequency,
        "format": fmt, "template_id": "default", "timezone": timezone_name,
        "time_of_day": time_of_day, "day_of_week": day_of_week,
        "day_of_month": day_of_month,
        "config_json": json.dumps({"sections": sections, "layout": layout}) if sections else json.dumps({"layout": layout}),
        "next_run_at": next_run_at, "legacy": legacy,
    }


async def save_schedule(tg_id, raw):
    if not await has_permission(tg_id, PERM_REPORTS):
        raise PermissionError("Reports permission is required.")
    from reports.scheduled_execution import compute_next_run
    data = _normalize_schedule_payload(raw)
    legacy = data.pop("legacy")
    db = await get_db()
    schedule_id = new_id("SCH")
    now = now_iso()
    row = {**data, "schedule_id": schedule_id, "enabled": 1, "created_by": tg_id,
           "created_at": now, "updated_at": now}
    if not legacy:
        row["next_run_at"] = compute_next_run(row, after=datetime.now(timezone.utc)).isoformat()
    await db.insert("scheduled_reports", row)
    await log_audit(tg_id, "scheduled_report_created", "schedule", schedule_id,
                    "%s · %s · %s · %s" % (row["name"], row["report_type"], row["frequency"], row["format"]))
    return schedule_id


async def edit_schedule_prompt(q, tg_id, schedule_id):
    db = await get_db()
    row = await db.fetchone("SELECT * FROM scheduled_reports WHERE schedule_id=?", (schedule_id,))
    if not row:
        await show_schedules(q, tg_id)
        return
    lines = [
        design.admin_signature("Edit Scheduled Report")[0], design.ADMIN_RULE,
        design.display("EDIT SCHEDULED REPORT"), "",
        design.field("Schedule", row.get("schedule_id")),
        design.field("Current name", row.get("name")),
        design.field("Current report type", row.get("report_type") or "CONSOLIDATED"),
        design.field("Current scope", row.get("scope")),
        design.field("Current recipients", row.get("recipients") or "-"),
        design.field("Current frequency", row.get("frequency")),
        design.field("Current format", row.get("format") or "pdf"),
        design.field("Current timezone", row.get("timezone") or "UTC"),
        design.field("Current time", row.get("time_of_day") or "09:00"),
        "",
        design.note("Send the full replacement in the add format. Send /cancel to stop."),
        design.note("Format: name | report_type | scope | recipients | frequency | format | timezone | time | sections | layout"),
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", [[
        InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:rep:schedules"),
    ]]))


async def edit_schedule(tg_id, schedule_id, raw):
    if not await has_permission(tg_id, PERM_REPORTS):
        raise PermissionError("Reports permission is required.")
    from reports.scheduled_execution import compute_next_run
    db = await get_db()
    row = await db.fetchone("SELECT * FROM scheduled_reports WHERE schedule_id=?", (schedule_id,))
    if not row:
        raise ValueError("Scheduled report not found.")
    lock_until = row.get("lock_expires_at")
    if row.get("claim_token") and lock_until:
        try:
            if datetime.fromisoformat(str(lock_until).replace("Z", "+00:00")) > datetime.now(timezone.utc):
                raise ValueError("This schedule is currently executing. Try again after it finishes.")
        except ValueError as exc:
            if "currently executing" in str(exc):
                raise
    data = _normalize_schedule_payload(raw)
    legacy = data.pop("legacy")
    # Editing an existing schedule is always a full configuration; treat a
    # 4-part text as legacy only when no other fields are supplied.
    enabled = int(row.get("enabled") or 0)
    merged = {**row, **data, "enabled": enabled, "updated_at": now_iso(),
              "retry_at": None, "attempts": 0, "last_error": None,
              "claim_token": None, "claimed_at": None, "lock_expires_at": None}
    if legacy and row:
        merged["next_run_at"] = data.get("next_run_at")
    else:
        merged["next_run_at"] = compute_next_run(merged, after=datetime.now(timezone.utc)).isoformat()
    update_data = {k: merged.get(k) for k in (
        "name", "report_type", "scope", "recipients", "frequency", "format",
        "template_id", "timezone", "time_of_day", "day_of_week", "day_of_month",
        "config_json", "next_run_at", "enabled", "updated_at", "retry_at",
        "attempts", "last_error", "claim_token", "claimed_at", "lock_expires_at",
    )}
    await db.update("scheduled_reports", update_data, "schedule_id=?", (schedule_id,))
    await log_audit(tg_id, "scheduled_report_edited", "schedule", schedule_id,
                    "%s · %s · %s" % (merged["name"], merged["next_run_at"], merged["frequency"]))
    return schedule_id


async def toggle_schedule(q, tg_id, schedule_id):
    if not await has_permission(tg_id, PERM_REPORTS):
        return
    from reports.scheduled_execution import compute_next_run
    db = await get_db()
    row = await db.fetchone("SELECT * FROM scheduled_reports WHERE schedule_id=?", (schedule_id,))
    if row:
        enabled = 0 if row.get("enabled") else 1
        data = {"enabled": enabled, "updated_at": now_iso()}
        if enabled:
            data["retry_at"] = None
            data["attempts"] = 0
            if not row.get("next_run_at") or str(row.get("next_run_at")) <= now_iso():
                try:
                    data["next_run_at"] = compute_next_run(row, after=datetime.now(timezone.utc)).isoformat()
                except ValueError as exc:
                    data["enabled"] = 0
                    data["last_status"] = "INVALID"
                    data["last_error"] = str(exc)[:500]
        else:
            data["claim_token"] = None
            data["claimed_at"] = None
            data["lock_expires_at"] = None
        await db.update("scheduled_reports", data, "schedule_id=?", (schedule_id,))
        await log_audit(tg_id, "scheduled_report_toggled", "schedule", schedule_id,
                        "enabled=%s" % data.get("enabled"))
    await show_schedules(q, tg_id)


async def schedule_delete_confirm(q, tg_id, schedule_id):
    db = await get_db()
    row = await db.fetchone("SELECT * FROM scheduled_reports WHERE schedule_id=?", (schedule_id,))
    if not row:
        await show_schedules(q, tg_id)
        return
    lines = [
        design.admin_signature("Delete Scheduled Report")[0], design.ADMIN_RULE,
        design.display("DELETE SCHEDULED REPORT"), "",
        design.field("Schedule", row.get("schedule_id")),
        design.field("Name", row.get("name")),
        design.field("Report type", row.get("report_type") or "CONSOLIDATED"),
        design.warning("The schedule stops. Historical execution records are kept."),
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", [
        [InlineKeyboardButton((_emoji_get('ui.confirm_delete_a5966c', '🗑️') + " Confirm Delete"), callback_data="admin:rep:schedule:delete_confirm:%s" % schedule_id)],
        [InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:rep:schedules")],
    ]))


async def delete_schedule(q, tg_id, schedule_id):
    if not await has_permission(tg_id, PERM_REPORTS):
        await show_schedules(q, tg_id)
        return False
    db = await get_db()
    row = await db.fetchone("SELECT * FROM scheduled_reports WHERE schedule_id=?", (schedule_id,))
    if not row:
        await show_schedules(q, tg_id)
        return False
    if row.get("claim_token"):
        lock_until = row.get("lock_expires_at")
        try:
            if lock_until and datetime.fromisoformat(str(lock_until).replace("Z", "+00:00")) > datetime.now(timezone.utc):
                await _screen(q, "\n".join([
                    design.admin_signature("Delete Scheduled Report")[0], design.ADMIN_RULE,
                    design.display("SCHEDULE BUSY"), "",
                    design.warning("This schedule is currently executing. Delete it after the execution finishes."),
                ]), submenu_kb("admin:sec:reports", [[
                    InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Scheduled Reports'), callback_data="admin:rep:schedules"),
                ]]))
                return False
        except ValueError:
            pass
    await db.delete("scheduled_reports", "schedule_id=?", (schedule_id,))
    await log_audit(tg_id, "scheduled_report_deleted", "schedule", schedule_id,
                    "%s · history retained" % row.get("name"))
    await show_schedules(q, tg_id)
    return True


async def handle_text(update, context, text):
    data = getattr(context, "user_data", None) or {}
    mode = data.get("admin_rep_mode")
    if not mode:
        return False
    tg_id = update.effective_user.id
    data.pop("admin_rep_mode", None)
    q = type("RepTextQuery", (), {
        "from_user": update.effective_user,
        "message": update.effective_message,
        "data": "",
    })()
    if mode == "evidence_search":
        await evidence_gallery(q, tg_id, 1, query=text.strip())
        return True
    if mode == "schedule_add":
        if not await has_permission(tg_id, PERM_REPORTS):
            await update.message.reply_text((_emoji_get('security.denied', '⛔') + " Insufficient permissions."))
            return True
        try:
            sid = await save_schedule(tg_id, text.strip())
        except (ValueError, PermissionError) as e:
            await update.message.reply_text((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️') + " ") + str(e))
            return True
        await update.message.reply_text((_emoji_get('ui.scheduled_report_saved_d844b4', '✅') + " Scheduled report saved: %s") % sid)
        return True
    if str(mode).startswith("schedule_edit:"):
        if not await has_permission(tg_id, PERM_REPORTS):
            await update.message.reply_text((_emoji_get('security.denied', '⛔') + " Insufficient permissions."))
            return True
        schedule_id = str(mode).split(":", 1)[1]
        try:
            await edit_schedule(tg_id, schedule_id, text.strip())
        except (ValueError, PermissionError) as e:
            await update.message.reply_text((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️') + " ") + str(e))
            return True
        await update.message.reply_text((_emoji_get('ui.scheduled_report_updated_bc3c59', '✅') + " Scheduled report updated: %s") % schedule_id)
        return True
    return False
