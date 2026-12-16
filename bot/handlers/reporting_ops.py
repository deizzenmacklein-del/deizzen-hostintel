"""Admin Features 05 — Reporting & Analytics.

Real database metrics, report archive, report generation, image & visual
evidence gallery, templates, export records and scheduled reports.
"""
import json
import logging
from datetime import datetime, timedelta, timezone

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot import evidence as evidence_store
from bot.keyboards.admin_kb import feature_section_menu, submenu_kb
from bot.operations import new_id, record_failure
from bot.ui import design
from bot.ui.formatting import render
from database.db import get_db, now_iso
from security.audit import log_audit
from security.auth import PERM_REPORTS, has_permission, is_admin, is_primary_owner

logger = logging.getLogger(__name__)

RANGES = {"all": ("All time", None), "today": ("Today", 1),
          "7d": ("Last 7 days", 7), "30d": ("Last 30 days", 30)}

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
    "footer": "⚡ POWERED BY DEIZZEN 001",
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
        "source_activity": await _one(db, "SELECT COUNT(*) c FROM registry_entries"),
    }


async def dashboard(q, tg_id, range_key="all"):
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
        ("📊 Analytics Dashboard", "admin:rep:analytics:%s" % range_key),
        ("🔢 Scan Statistics", "admin:rep:scans:%s" % range_key),
        ("👥 User Activity Analytics", "admin:rep:users:%s" % range_key),
        ("🛰️ Source & Discovery Analytics", "admin:rep:sources:%s" % range_key),
        ("🗄️ Report Archive", "admin:rep:archive:1"),
        ("📄 Report Generation", "admin:rep:generate"),
        ("🖼️ Image & Visual Evidence", "admin:rep:evidence:1"),
        ("📋 Report Templates", "admin:rep:templates"),
        ("📤 Export Management", "admin:rep:exports:1"),
        ("🗓️ Scheduled Reports", "admin:rep:schedules"),
    ])
    range_row = [
        InlineKeyboardButton(
            ("✅ " if key == range_key else "") + label,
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
        design.category("📅", "Last 7 Days"),
    ]
    for day, values in days.items():
        lines.append(design.bullet("%s · scans %d · images %d · reports %d" % (
            day, values["scans"], values["images"], values["reports"],
        )))
    await _screen(q, "\n".join(lines), feature_section_menu("reports", [
        ("🔢 Scan Statistics", "admin:rep:scans:%s" % range_key),
        ("👥 User Activity Analytics", "admin:rep:users:%s" % range_key),
        ("🗄️ Report Archive", "admin:rep:archive:1"),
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
        lines.append(design.category("🔢", kind))
        lines.append(design.field("Total", total))
        lines.append(design.field("Completed", completed))
        lines.append(design.field("Failed", failed))
        lines.append(design.field("Cancelled", cancelled))
    bulk = await db.fetchall("SELECT status, COUNT(*) c FROM bulk_operations GROUP BY status")
    lines += ["", design.category("📦", "Bulk Operations")]
    if bulk:
        for row in bulk:
            lines.append(design.bullet("%s: %s" % (row["status"], row["c"])))
    else:
        lines.append(design.note("No bulk operations recorded."))
    await _screen(q, "\n".join(lines), feature_section_menu("reports", [
        ("👥 User Activity Analytics", "admin:rep:users:%s" % range_key),
        ("📊 Analytics Dashboard", "admin:rep:analytics:%s" % range_key),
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
        ("🔢 Scan Statistics", "admin:rep:scans:%s" % range_key),
        ("🗄️ Report Archive", "admin:rep:archive:1"),
    ]))


async def source_analytics(q, tg_id, range_key="all"):
    db = await get_db()
    total_sources = await _one(db, "SELECT COUNT(*) c FROM registry_entries")
    verified = await _one(db, "SELECT COUNT(*) c FROM registry_entries WHERE verification_status='VERIFIED'")
    unverified = await _one(db, "SELECT COUNT(*) c FROM registry_entries WHERE verification_status='UNVERIFIED'")
    rejected = await _one(db, "SELECT COUNT(*) c FROM registry_entries WHERE verification_status='REJECTED' OR status='REJECTED'")
    discovered = await _one(db, "SELECT COUNT(*) c FROM discovered_hosts")
    discovered_unique = await _one(db, "SELECT COUNT(DISTINCT host) c FROM discovered_hosts")
    imports = await _one(db, "SELECT COUNT(*) c FROM import_records")
    import_items = await _one(db, "SELECT COUNT(*) c FROM import_items")
    imports_ok = await _one(db, "SELECT COUNT(*) c FROM import_items WHERE validation_status='VALID'")
    from bot.handlers.source_registry import source_stats
    src = await source_stats()
    lines = [
        design.admin_signature("Source & Discovery Analytics")[0], design.ADMIN_RULE,
        design.display("SOURCE & DISCOVERY ANALYTICS"), "",
        design.field("Sources registered", total_sources),
        design.field("Sources verified", verified),
        design.field("Sources unverified", unverified),
        design.field("Sources rejected", rejected),
        design.field("Duplicate records", src["duplicates"]),
        design.field("Discovery observations", discovered),
        design.field("Unique discovered hosts", discovered_unique),
        design.field("Imports", imports),
        design.field("Import items", import_items),
        design.field("Accepted import items", imports_ok),
        design.field("Rejected import items", import_items - imports_ok - await _one(db, "SELECT COUNT(*) c FROM import_items WHERE validation_status='DUPLICATE'")),
        "",
        design.category("🗂️", "Discovery Outcomes"),
    ]
    outcomes = await db.fetchall(
        "SELECT classification, COUNT(*) c FROM discovered_hosts GROUP BY classification ORDER BY c DESC LIMIT 20"
    )
    if outcomes:
        for row in outcomes:
            lines.append(design.bullet("%s: %s" % (row["classification"] or "UNKNOWN", row["c"])))
    else:
        lines.append(design.note("No discovery outcomes stored."))
    await _screen(q, "\n".join(lines), feature_section_menu("reports", [
        ("🗄️ Report Archive", "admin:rep:archive:1"),
        ("📊 Analytics Dashboard", "admin:rep:home:%s" % range_key),
    ]))


async def report_archive(q, tg_id, page=1):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    per_page = 6
    # Build archive from actual scans, image scans and recorded reports.
    scans = await db.fetchall(
        "SELECT job_id, scan_type, target, user_telegram_id, status, created_at "
        "FROM scan_jobs WHERE status IN ('COMPLETED','SUCCESS','PARTIAL','FAILED') ORDER BY id DESC LIMIT 200"
    )
    images = await db.fetchall(
        "SELECT image_scan_id, filename, user_telegram_id, status, created_at "
        "FROM image_scans WHERE status IN ('COMPLETED','PARTIAL','FAILED') ORDER BY id DESC LIMIT 200"
    )
    records = await db.fetchall(
        "SELECT * FROM report_records ORDER BY id DESC LIMIT 100"
    )
    items = []
    for row in scans:
        items.append({
            "report_id": "RPT-" + str(row["job_id"]),
            "report_type": row.get("scan_type"),
            "reference": row.get("job_id"),
            "target": row.get("target"),
            "owner": row.get("user_telegram_id"),
            "created_at": row.get("created_at"),
            "format": "PDF/TXT/CSV/XLSX",
            "status": "FAILED" if str(row.get("status")).upper() == "FAILED" else "READY",
            "available": str(row.get("status")).upper() != "FAILED",
            "scan": True,
        })
    for row in images:
        items.append({
            "report_id": "RPT-" + str(row["image_scan_id"]),
            "report_type": "IMAGE_SCAN",
            "reference": row.get("image_scan_id"),
            "target": row.get("filename"),
            "owner": row.get("user_telegram_id"),
            "created_at": row.get("created_at"),
            "format": "PDF/TXT/CSV/XLSX",
            "status": "FAILED" if str(row.get("status")).upper() == "FAILED" else "READY",
            "available": str(row.get("status")).upper() != "FAILED",
            "scan": False,
        })
    for row in records:
        items.append({
            "report_id": row.get("report_id"),
            "report_type": row.get("report_type"),
            "reference": row.get("reference"),
            "target": row.get("target"),
            "owner": row.get("owner_telegram_id"),
            "created_at": row.get("created_at"),
            "format": row.get("format"),
            "status": row.get("status"),
            "available": row.get("status") != "FAILED",
            "scan": str(row.get("reference") or "").startswith("SCAN-"),
            "error": row.get("error"),
        })
    items.sort(key=lambda x: str(x.get("created_at") or ""), reverse=True)
    total = len(items)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    shown = items[(page - 1) * per_page:page * per_page]
    lines = [
        design.admin_signature("Report Archive")[0], design.ADMIN_RULE,
        design.display("REPORT ARCHIVE"), "",
        design.field("Records", "%d · page %d/%d" % (total, page, pages)), "",
    ]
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
                InlineKeyboardButton("📕 PDF", callback_data="admin:rep:reexport:pdf:%s" % ref),
                InlineKeyboardButton("📝 TXT", callback_data="admin:rep:reexport:txt:%s" % ref),
                InlineKeyboardButton("📊 CSV", callback_data="admin:rep:reexport:csv:%s" % ref),
                InlineKeyboardButton("📗 Excel", callback_data="admin:rep:reexport:xlsx:%s" % ref),
            ])
        elif str(ref).startswith("IMG-"):
            kb.append([
                InlineKeyboardButton("📕 PDF", callback_data="image:export:%s:pdf" % ref),
                InlineKeyboardButton("📗 Excel", callback_data="image:export:%s:xlsx" % ref),
            ])
    if not shown:
        lines.append(design.note("No archived reports yet."))
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton("⬅️ Prev", callback_data="admin:rep:archive:%d" % (page - 1)))
    if page < pages:
        nav.append(InlineKeyboardButton("➡️ Next", callback_data="admin:rep:archive:%d" % (page + 1)))
    if nav:
        kb.append(nav)
    kb.append([InlineKeyboardButton("📄 Generate Report", callback_data="admin:rep:generate")])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


async def show_generation(q, tg_id):
    db = await get_db()
    scans = await db.fetchall(
        "SELECT job_id, scan_type, target, created_at FROM scan_jobs "
        "WHERE status IN ('COMPLETED','SUCCESS','PARTIAL') ORDER BY id DESC LIMIT 8"
    )
    images = await db.fetchall(
        "SELECT image_scan_id, filename, created_at FROM image_scans "
        "WHERE status IN ('COMPLETED','PARTIAL') ORDER BY id DESC LIMIT 4"
    )
    lines = [
        design.admin_signature("Report Generation")[0], design.ADMIN_RULE,
        design.display("REPORT GENERATION"), "",
        design.note("Choose a stored scan and an export format. Branding, scan references, timestamps and contact details come from the report template."),
        design.note("Supported formats: PDF, TXT, CSV and genuine XLSX."),
        "",
    ]
    kb = []
    for row in scans:
        lines.append(design.bullet("%s · %s · %s" % (row["job_id"], row["scan_type"], row["target"])))
        kb.append([
            InlineKeyboardButton("📕 PDF", callback_data="admin:rep:gen:pdf:%s" % row["job_id"]),
            InlineKeyboardButton("📝 TXT", callback_data="admin:rep:gen:txt:%s" % row["job_id"]),
            InlineKeyboardButton("📊 CSV", callback_data="admin:rep:gen:csv:%s" % row["job_id"]),
            InlineKeyboardButton("📗 XLSX", callback_data="admin:rep:gen:xlsx:%s" % row["job_id"]),
        ])
    for row in images:
        lines.append(design.bullet("%s · Image · %s" % (row["image_scan_id"], row["filename"])))
        kb.append([
            InlineKeyboardButton("📕 PDF", callback_data="admin:rep:genimg:pdf:%s" % row["image_scan_id"]),
            InlineKeyboardButton("📗 XLSX", callback_data="admin:rep:genimg:xlsx:%s" % row["image_scan_id"]),
        ])
    if not scans and not images:
        lines.append(design.note("No completed scans are available to generate a report."))
    kb.append([InlineKeyboardButton("🗄️ Report Archive", callback_data="admin:rep:archive:1")])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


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
    fmt = str(fmt or "pdf").lower()
    if fmt not in ("pdf", "txt", "csv", "xlsx"):
        fmt = "pdf"
    started = now_iso()
    try:
        if image:
            from image_scanner import store
            from bot.report_export import build_image_export
            scan = await store.load_scan(reference)
            if not scan:
                raise ValueError("Image scan not found.")
            doc, filename = await build_image_export(scan, fmt)
        else:
            from bot.report_export import build_scan_export
            built = await build_scan_export(reference, fmt)
            if not built:
                raise ValueError("Scan report data is not available.")
            doc, filename, _text = built
        # Record the report and export.
        db = await get_db()
        await db.insert("report_records", {
            "report_id": new_id("RPT"), "report_type": "IMAGE_SCAN" if image else "SCAN",
            "reference": reference, "target": reference, "owner_telegram_id": tg_id,
            "format": fmt, "status": "READY", "filename": filename,
            "created_at": now_iso(), "generated_at": now_iso(),
        })
        await _record_export(tg_id, "IMAGE" if image else "SCAN", fmt, reference,
                             filename=filename, size=len(doc), started=started)
        await log_audit(tg_id, "report_generated", "report", reference,
                        "%s %s" % (fmt, filename))
        await q.message.reply_document(document=doc, filename=filename)
        return doc, filename
    except Exception as e:
        await record_failure("REPORT", "Report generation failed: %s" % e,
                             "report", reference, tg_id, diagnostic=str(e))
        await _record_export(tg_id, "IMAGE" if image else "SCAN", fmt, reference,
                             status="FAILED", error=str(e)[:500], started=started)
        await _screen(q, "\n".join([
            design.category(design.GLYPH["bad"], "Report Generation Failed"), "",
            design.field("Reference", reference),
            design.field("Format", fmt),
            design.warning(str(e)[:300]),
            design.note("The failure was recorded in Export Management and Operation Failures."),
        ]), submenu_kb("admin:sec:reports", [
            [InlineKeyboardButton("📤 Export Management", callback_data="admin:rep:exports:1")],
        ]))
        return None, None


async def evidence_gallery(q, tg_id, page=1, query=None, category=None):
    rows, page, pages, total = await evidence_store.list_evidence(
        page=page, category=category, query=query,
    )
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
        mark = "🖼️" if row.get("file_available") else "📄"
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
        nav.append(InlineKeyboardButton("⬅️ Prev", callback_data="admin:rep:evidence:%d" % (page - 1)))
    if page < pages:
        nav.append(InlineKeyboardButton("➡️ Next", callback_data="admin:rep:evidence:%d" % (page + 1)))
    if nav:
        kb.append(nav)
    kb.append([
        InlineKeyboardButton("🔍 Search Evidence", callback_data="admin:rep:evsearch"),
        InlineKeyboardButton("↻ Refresh", callback_data="admin:rep:evidence:1"),
    ])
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
            "🖼️ View Image", callback_data="admin:rep:evimg:%s" % row.get("evidence_id"),
        )])
    if row.get("image_scan_id"):
        kb.append([InlineKeyboardButton(
            "🖼️ Open Image Scan", callback_data="image:open:%s" % row.get("image_scan_id"),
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
    except Exception as e:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["warning"], "Image Preview Unavailable"), "",
            design.warning(str(e)[:200]),
        ]), submenu_kb("admin:sec:reports", [
            [InlineKeyboardButton("👁️ Evidence Detail", callback_data="admin:rep:ev:%s" % evidence_id)],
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
        design.note("Sections: " + ", ".join(config.get("sections") or [])),
    ]
    kb = [
        [InlineKeyboardButton(
            "📐 Layout: %s" % str(config.get("layout", "detailed")).title(),
            callback_data="admin:rep:tpl:toggle:layout",
        ), InlineKeyboardButton(
            "🖼️ Evidence images: %s" % ("ON" if config.get("evidence_images") else "OFF"),
            callback_data="admin:rep:tpl:toggle:evidence_images",
        )],
        [InlineKeyboardButton(
            "📋 Tables: %s" % ("ON" if config.get("tables") else "OFF"),
            callback_data="admin:rep:tpl:toggle:tables",
        ), InlineKeyboardButton(
            "🏷️ Captions: %s" % ("ON" if config.get("captions") else "OFF"),
            callback_data="admin:rep:tpl:toggle:captions",
        )],
        [InlineKeyboardButton(
            "🕒 Timestamps: %s" % ("ON" if config.get("timestamps") else "OFF"),
            callback_data="admin:rep:tpl:toggle:timestamps",
        ), InlineKeyboardButton(
            "🆔 References: %s" % ("ON" if config.get("references") else "OFF"),
            callback_data="admin:rep:tpl:toggle:references",
        )],
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


async def toggle_template_option(q, tg_id, option):
    if not await has_permission(tg_id, PERM_REPORTS):
        return
    if option not in ("layout", "evidence_images", "tables", "captions", "timestamps", "references"):
        await show_templates(q, tg_id)
        return
    row = await ensure_template()
    config = dict(DEFAULT_TEMPLATE)
    try:
        config.update(json.loads(row.get("config_json") or "{}"))
    except Exception:
        pass
    if option == "layout":
        config["layout"] = "compact" if config.get("layout") != "compact" else "detailed"
    else:
        config[option] = not bool(config.get(option))
    db = await get_db()
    await db.update("report_templates", {
        "config_json": json.dumps(config), "updated_by": tg_id,
        "updated_at": now_iso(),
    }, "template_id='default'")
    await log_audit(tg_id, "report_template_updated", "template", "default",
                    "%s=%s" % (option, config.get(option)))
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
        kb.append([InlineKeyboardButton("⬅️ Prev", callback_data="admin:rep:exports:%d" % (page - 1))])
    if page < pages:
        kb.append([InlineKeyboardButton("➡️ Next", callback_data="admin:rep:exports:%d" % (page + 1))])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


async def show_schedules(q, tg_id):
    db = await get_db()
    rows = await db.fetchall("SELECT * FROM scheduled_reports ORDER BY id DESC LIMIT 30")
    lines = [
        design.admin_signature("Scheduled Reports")[0], design.ADMIN_RULE,
        design.display("SCHEDULED REPORTS"), "",
        design.note("Scheduled execution is only offered for configured reports. No duplicate runs are created."),
        "",
    ]
    kb = []
    if not rows:
        lines.append(design.note("No scheduled reports are configured."))
    for row in rows:
        glyph, _ = design.status_word("ACTIVE" if row.get("enabled") else "CANCELLED")
        lines.append(design.bullet("%s %s · %s · scope %s · %s · next %s · last %s (%s)" % (
            glyph, row.get("schedule_id"), row.get("name"), row.get("scope"),
            row.get("frequency"), row.get("next_run_at") or "-",
            row.get("last_run_at") or "-", row.get("last_status") or "-",
        )))
        kb.append([InlineKeyboardButton(
            "🟢 Disable" if row.get("enabled") else "⚪ Enable",
            callback_data="admin:rep:schedule:toggle:%s" % row.get("schedule_id"),
        )])
    kb.append([InlineKeyboardButton("➕ Add Schedule", callback_data="admin:rep:schedule:add")])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", kb))


async def schedule_add_prompt(q):
    lines = [
        design.admin_signature("Add Scheduled Report")[0], design.ADMIN_RULE,
        design.display("ADD SCHEDULED REPORT"), "",
        design.field("Format", "name | scope | recipients | frequency"),
        design.note("Example: Weekly Summary | all | 123456 | WEEKLY"),
        design.note("Frequency: DAILY, WEEKLY or MONTHLY. Send /cancel to stop."),
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:reports", [[
        InlineKeyboardButton("❌ Cancel", callback_data="admin:rep:schedules"),
    ]]))


async def save_schedule(tg_id, raw):
    parts = [p.strip() for p in str(raw or "").split("|")]
    if len(parts) < 4 or not parts[0] or not parts[1]:
        raise ValueError("Send: name | scope | recipients | frequency")
    frequency = parts[3].upper()
    if frequency not in ("DAILY", "WEEKLY", "MONTHLY"):
        raise ValueError("Frequency must be DAILY, WEEKLY or MONTHLY.")
    recipients = [r.strip() for r in parts[2].split(",") if r.strip()]
    for r in recipients:
        if not r.lstrip("-").isdigit():
            raise ValueError("Recipients must be numeric Telegram IDs.")
    now = datetime.now(timezone.utc)
    delta = timedelta(days=1 if frequency == "DAILY" else 7 if frequency == "WEEKLY" else 30)
    db = await get_db()
    schedule_id = new_id("SCH")
    await db.insert("scheduled_reports", {
        "schedule_id": schedule_id, "name": parts[0][:120], "scope": parts[1][:120],
        "recipients": ",".join(recipients), "frequency": frequency,
        "next_run_at": (now + delta).isoformat(), "enabled": 1,
        "created_by": tg_id, "created_at": now_iso(), "updated_at": now_iso(),
    })
    await log_audit(tg_id, "scheduled_report_created", "schedule", schedule_id,
                    "%s · %s · %s" % (parts[0], parts[1], frequency))
    return schedule_id


async def toggle_schedule(q, tg_id, schedule_id):
    if not await has_permission(tg_id, PERM_REPORTS):
        return
    db = await get_db()
    row = await db.fetchone("SELECT * FROM scheduled_reports WHERE schedule_id=?", (schedule_id,))
    if row:
        await db.update("scheduled_reports", {
            "enabled": 0 if row.get("enabled") else 1, "updated_at": now_iso(),
        }, "schedule_id=?", (schedule_id,))
        await log_audit(tg_id, "scheduled_report_toggled", "schedule", schedule_id,
                        "enabled=%s" % (0 if row.get("enabled") else 1))
    await show_schedules(q, tg_id)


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
            await update.message.reply_text("⛔ Insufficient permissions.")
            return True
        try:
            sid = await save_schedule(tg_id, text.strip())
        except ValueError as e:
            await update.message.reply_text("⚠️ " + str(e))
            return True
        await update.message.reply_text("✅ Scheduled report saved: %s" % sid)
        return True
    return False
