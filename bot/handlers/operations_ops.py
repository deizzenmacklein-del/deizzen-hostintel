"""Admin Features 01 (System Overview) and 04 (Scan & Operations)."""
from bot.ui.emoji import get as _emoji_get
import json
import logging

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.app_info import (
    database_info, git_info, runtime_info, service_health, system_metrics,
)
from bot.keyboards.admin_kb import (
    feature_section_menu, submenu_kb, admin_export_items, admin_export_row,
)
from bot.operations import (
    bulletin_items, list_bulk_operations, list_failures, list_workers,
)
from bot.ui import design
from bot.ui.formatting import render
from bot.services.cancel_service import (
    ACTION_CANCEL_DISCOVERY, ACTION_CANCEL_HOST, ACTION_CANCEL_PORT,
    request_scan_cancel,
)
from config.settings import Config
from database.db import get_db, now_iso
from security.audit import log_audit
from security.auth import (
    PERM_SCAN_CANCEL, PERM_SCAN_MGMT, has_permission, is_admin,
)

logger = logging.getLogger(__name__)


async def _screen(q, text, markup=None):
    from bot.handlers.callbacks import replace_screen
    await replace_screen(q, render(text), markup=markup)


def _bytes(value):
    try:
        n = float(value or 0)
    except (TypeError, ValueError):
        return "UNAVAILABLE"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024.0 or unit == "TB":
            return "%.1f %s" % (n, unit) if unit != "B" else "%d B" % int(n)
        n /= 1024.0
    return "UNAVAILABLE"


def _duration(seconds):
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return "UNAVAILABLE"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days:
        return "%dd %dh %dm" % (days, hours, minutes)
    if hours:
        return "%dh %dm" % (hours, minutes)
    if minutes:
        return "%dm %ds" % (minutes, secs)
    return "%ds" % secs


def _count(db, sql, params=()):
    # Async helper intentionally not used; kept for clarity.
    return None


async def _one(db, sql, params=()):
    row = await db.fetchone(sql, params)
    return int((row or {}).get("c") or 0)


# --- System Overview ---------------------------------------------------------

async def overview_dashboard(q, tg_id):
    rt = runtime_info()
    git = git_info()
    metrics = system_metrics()
    db_info = await database_info()
    lines = [
        design.admin_signature("System Overview")[0], design.ADMIN_RULE,
        design.display("SYSTEM OVERVIEW"), "",
        design.category((_emoji_get('ui.glyph_desktop_computer_716bbe', '🖥️')), "Infrastructure Overview"),
        design.field("Application", rt["app_name"]),
        design.field("Version", rt["version"]),
        design.field("Hostname", rt["hostname"]),
        design.field("Operating system", rt["os"]),
        design.field("Kernel", rt["kernel"]),
        design.field("Runtime", "Python " + rt["python"]),
        design.field("Environment", rt["environment"]),
        design.field("Application uptime", _duration(rt["uptime_seconds"])),
        design.field("Deployment commit", git["commit"][:12]),
        design.field("Deployment branch", git["branch"]),
        design.field("Database connection", db_info["status"]),
        design.field("Storage status", "AVAILABLE" if metrics["disk_total"] else "UNAVAILABLE"),
        design.field("Process status", "RUNNING (PID %s)" % rt["pid"]),
        "",
        design.category((_emoji_get('ui.glyph_chart_with_upwards_trend_c69df3', '📈')), "Resource Utilization"),
    ]
    cpu = metrics["cpu_percent"]
    lines.append(design.field("CPU usage", "%s%% %s" % (
        cpu if cpu is not None else "UNAVAILABLE",
        design.progress_bar(cpu) if cpu is not None else "",
    )))
    if metrics["load"]:
        lines.append(design.field("Load average", ", ".join(str(x) for x in metrics["load"])))
    if metrics["memory_total"]:
        lines.append(design.field("Memory usage", "%s%% %s" % (
            metrics["memory_percent"], design.progress_bar(metrics["memory_percent"]),
        )))
        lines.append(design.field("Memory available", _bytes(metrics["memory_available"])))
    else:
        lines.append(design.field("Memory usage", "UNAVAILABLE"))
    if metrics["disk_total"]:
        lines.append(design.field("Storage usage", "%s%% %s" % (
            metrics["disk_percent"], design.progress_bar(metrics["disk_percent"]),
        )))
        lines.append(design.field("Storage available", _bytes(metrics["disk_free"])))
    else:
        lines.append(design.field("Storage usage", "UNAVAILABLE"))
    if metrics["net_rx_bytes"] is not None:
        lines.append(design.field("Network traffic", "RX %s · TX %s" % (
            _bytes(metrics["net_rx_bytes"]), _bytes(metrics["net_tx_bytes"]),
        )))
    else:
        lines.append(design.field("Network traffic", "UNAVAILABLE"))
    lines += ["", design.category((_emoji_get('ui.glyph_stethoscope_a63e12', '🩺')), "Service Health")]
    for item in await service_health():
        glyph, _ = design.status_word(item["status"])
        lines.append(design.bullet("%s %s: %s%s" % (
            glyph, item["name"], item["status"],
            (" · " + item["detail"]) if item.get("detail") else "",
        )))
        if item.get("last_failure"):
            lines.append(design.note("  last failure %s: %s" % (
                str(item["last_failure"])[:19], str(item.get("last_failure_message") or "")[:100],
            )))
    markup = feature_section_menu("overview", [
        ((_emoji_get('ui.system_alerts_508b1b', '🧩') + " System Alerts"), "admin:ov:alerts"),
        ((_emoji_get('ui.recent_system_events_444959', '📜') + " Recent System Events"), "admin:ov:events"),
        ((_emoji_get('ui.system_activity_summary_45639c', '📊') + " System Activity Summary"), "admin:ov:activity"),
        ((_emoji_get('ui.service_health_84abe9', '🩺') + " Service Health"), "admin:ov:health"),
        ((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), "admin:sec:overview"),
    ])
    await _screen(q, "\n".join(lines), markup)


async def overview_events(q):
    db = await get_db()
    events = await db.fetchall(
        "SELECT * FROM system_events ORDER BY id DESC LIMIT 30"
    )
    failures = await db.fetchall(
        "SELECT * FROM operation_failures ORDER BY id DESC LIMIT 15"
    )
    audits = await db.fetchall(
        "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 15"
    )
    lines = [
        design.admin_signature("Recent System Events")[0], design.ADMIN_RULE,
        design.display("RECENT SYSTEM EVENTS"), "",
    ]
    if not events and not failures and not audits:
        lines.append(design.note("No system events have been recorded yet."))
    for row in events:
        lines.append(design.bullet("[%s] %s · %s · %s" % (
            row.get("severity"), str(row.get("created_at") or "")[:19],
            row.get("category"), row.get("message"),
        )))
    for row in failures:
        lines.append(design.bullet("[FAILURE] %s · %s · %s" % (
            str(row.get("created_at") or "")[:19], row.get("category"),
            row.get("message"),
        )))
    for row in audits:
        lines.append(design.bullet("[AUDIT] %s · actor %s · %s %s" % (
            str(row.get("timestamp") or "")[:19], row.get("actor_telegram_id"),
            row.get("action"), row.get("target_id") or "",
        )))
    await _screen(q, "\n".join(lines), feature_section_menu("overview", [
        ((_emoji_get('ui.system_alerts_508b1b', '🧩') + " System Alerts"), "admin:ov:alerts"),
        ((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), "admin:ov:events"),
    ]))


async def overview_alerts(q):
    db = await get_db()
    alerts = await db.fetchall("SELECT * FROM alerts ORDER BY id DESC LIMIT 30")
    lines = [
        design.admin_signature("System Alerts")[0], design.ADMIN_RULE,
        design.display("SYSTEM ALERTS"), "",
    ]
    groups = {"CRITICAL": [], "WARNING": [], "INFO": [], "RESOLVED": [], "UNRESOLVED": []}
    for alert in alerts:
        sev = str(alert.get("severity") or "INFO").upper()
        if alert.get("resolved_at"):
            key = "RESOLVED"
        elif sev in ("CRITICAL", "HIGH"):
            key = "CRITICAL"
        elif sev in ("WARNING", "MEDIUM"):
            key = "WARNING"
        elif sev in ("INFO", "LOW"):
            key = "INFO"
        else:
            key = "UNRESOLVED"
        if not alert.get("resolved_at") and key in ("CRITICAL", "WARNING"):
            groups["UNRESOLVED"].append(alert)
        groups[key].append(alert)
    any_alert = False
    for key in ("CRITICAL", "WARNING", "INFO", "UNRESOLVED", "RESOLVED"):
        lines.append(design.category(
            (_emoji_get('ui.glyph_large_red_circle_78d34f', '🔴')) if key in ("CRITICAL", "UNRESOLVED") else (_emoji_get('ui.glyph_large_yellow_circle_59425b', '🟡')) if key == "WARNING" else (_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')) if key == "RESOLVED" else "ℹ️",
            "%s (%d)" % (key.title(), len(groups[key])),
        ))
        if not groups[key]:
            lines.append(design.note("No alerts in this group."))
        for alert in groups[key][:10]:
            any_alert = True
            lines.append(design.bullet("%s · %s · %s" % (
                str(alert.get("created_at") or "")[:19], alert.get("title"),
                alert.get("message"),
            )))
        lines.append("")
    if not any_alert:
        lines.append(design.note("No alerts recorded."))
    rows = []
    if alerts:
        open_alerts = [a for a in alerts if not a.get("resolved_at")]
        if open_alerts and await has_permission(q.from_user.id, PERM_SCAN_MGMT):
            rows.append([InlineKeyboardButton(
                (_emoji_get('ui.resolve_all_open_alerts_65caa8', '✅') + " Resolve All Open Alerts"), callback_data="admin:ov:alerts:resolve",
            )])
    await _screen(q, "\n".join(lines), feature_section_menu("overview", rows))


async def resolve_alerts(q, tg_id):
    if not await is_admin(tg_id):
        return
    db = await get_db()
    await db.execute(
        "UPDATE alerts SET resolved_by=?, resolved_at=?, resolution_note=? WHERE resolved_at IS NULL",
        (tg_id, now_iso(), "resolved from System Overview"),
    )
    await log_audit(tg_id, "alerts_resolved", "alert", "open", "resolved open alerts")
    await overview_alerts(q)


async def overview_activity(q):
    db = await get_db()
    scans = await db.fetchall("SELECT status, COUNT(*) c FROM scan_jobs GROUP BY status")
    scan_map = {r["status"]: int(r["c"] or 0) for r in scans}
    lines = [
        design.admin_signature("System Activity Summary")[0], design.ADMIN_RULE,
        design.display("SYSTEM ACTIVITY SUMMARY"), "",
        design.field("Registrations", await _one(db, "SELECT COUNT(*) c FROM users")),
        design.field("Approvals", await _one(db, "SELECT COUNT(*) c FROM account_status_history WHERE new_state='APPROVED'")),
        design.field("Active users", await _one(db, "SELECT COUNT(*) c FROM users WHERE state='APPROVED'")),
        design.field("Scans", sum(scan_map.values())),
        design.field("Completed scans", scan_map.get("COMPLETED", 0)),
        design.field("Running scans", scan_map.get("RUNNING", 0) + scan_map.get("STARTED", 0)),
        design.field("Failed scans", scan_map.get("FAILED", 0)),
        design.field("Discoveries", await _one(db, "SELECT COUNT(*) c FROM scan_jobs WHERE scan_type='DISCOVERY'")),
        design.field("Image scans", await _one(db, "SELECT COUNT(*) c FROM image_scans")),
        design.field("Reports generated", await _one(db, "SELECT COUNT(*) c FROM report_records")),
        design.field("Administrative actions", await _one(db, "SELECT COUNT(*) c FROM audit_logs")),
    ]
    await _screen(q, "\n".join(lines), feature_section_menu("overview", [
        ((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), "admin:ov:activity"),
        ((_emoji_get('ui.system_events_e56ac1', '📜') + " System Events"), "admin:ov:events"),
    ]))


async def overview_health(q):
    lines = [
        design.admin_signature("Service Health")[0], design.ADMIN_RULE,
        design.display("SERVICE HEALTH"), "",
    ]
    for item in await service_health():
        glyph, _ = design.status_word(item["status"])
        lines.append(design.bullet("%s %s · %s" % (glyph, item["name"], item["status"])))
        if item.get("detail"):
            lines.append(design.note("  " + str(item["detail"])))
        if item.get("last_event"):
            lines.append(design.note("  last event: " + str(item["last_event"])[:19]))
        if item.get("last_failure"):
            lines.append(design.note("  last failure: %s · %s" % (
                str(item["last_failure"])[:19], item.get("last_failure_message"),
            )))
    await _screen(q, "\n".join(lines), feature_section_menu("overview", [
        ((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), "admin:ov:health"),
        ((_emoji_get('ui.system_overview_44e45a', '📊') + " System Overview"), "admin:sec:overview"),
    ]))


# --- Scan & Operations -------------------------------------------------------

STATUS_MAP = {
    "all": None,
    "running": ("RUNNING", "STARTED"),
    "queued": ("PENDING", "QUEUED"),
    "completed": ("COMPLETED", "SUCCESS"),
    "failed": ("FAILED", "ERROR"),
    "cancelled": ("CANCELLED",),
}


async def scans_dashboard(q, tg_id):
    db = await get_db()
    counts = {}
    for key, statuses in STATUS_MAP.items():
        if not statuses:
            counts[key] = await _one(db, "SELECT COUNT(*) c FROM scan_jobs")
        else:
            marks = ",".join("?" for _ in statuses)
            counts[key] = await _one(
                db, "SELECT COUNT(*) c FROM scan_jobs WHERE status IN (%s)" % marks, statuses,
            )
    images_running = await _one(db, "SELECT COUNT(*) c FROM image_scans WHERE status='RUNNING'")
    workers = await list_workers()
    active_workers = sum(1 for w in workers if str(w.get("status") or "").upper() in ("ONLINE", "RUNNING", "ACTIVE"))
    failures = await _one(db, "SELECT COUNT(*) c FROM operation_failures WHERE status='OPEN'")
    lines = [
        design.admin_signature("Scan & Operations")[0], design.ADMIN_RULE,
        design.display("SCAN & OPERATIONS"), "",
        design.field("Total scans", counts["all"] + images_running),
        design.field("Running scans", counts["running"] + images_running),
        design.field("Queued scans", counts["queued"]),
        design.field("Completed scans", counts["completed"]),
        design.field("Failed scans", counts["failed"]),
        design.field("Cancelled scans", counts["cancelled"]),
        design.field("Active workers", active_workers),
        design.field("Failed operations", failures),
        "",
        design.note("Scan ID is the user-facing reference. Progress is shown by stage and elapsed time."),
    ]
    markup = feature_section_menu("scans", [
        ((_emoji_get('ui.all_scans_1e5a31', '📋') + " All Scans"), "admin:ops:list:all:1"),
        ((_emoji_get('status.running', '🔄') + " Running Scans"), "admin:ops:list:running:1"),
        ((_emoji_get('status.queued', '🕒') + " Queued Scans"), "admin:ops:list:queued:1"),
        ((_emoji_get('status.completed', '✅') + " Completed Scans"), "admin:ops:list:completed:1"),
        ((_emoji_get('status.failed', '⚠️') + " Failed Scans"), "admin:ops:list:failed:1"),
        ((_emoji_get('status.cancelled', '⛔') + " Cancelled Scans"), "admin:ops:list:cancelled:1"),
        ((_emoji_get('ui.bulk_operations_39aa59', '📦') + " Bulk Operations"), "admin:ops:bulk"),
        ((_emoji_get('ui.worker_management_95769c', '👷') + " Worker Management"), "admin:ops:workers"),
        ((_emoji_get('ui.operation_failures_caf787', '🛠️') + " Operation Failures"), "admin:ops:failures"),
        *admin_export_items("scans", "all"),
    ])
    await _screen(q, "\n".join(lines), markup)


async def show_scan_list(q, tg_id, view="all", page=1):
    view = str(view or "all").lower()
    if view not in STATUS_MAP:
        view = "all"
    per_page = 8
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    db = await get_db()
    statuses = STATUS_MAP[view]
    params = []
    where = ""
    if statuses:
        marks = ",".join("?" for _ in statuses)
        where = " WHERE status IN (%s)" % marks
        params = list(statuses)
    total = await _one(db, "SELECT COUNT(*) c FROM scan_jobs" + where, tuple(params))
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT * FROM scan_jobs" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
        tuple(params) + (per_page, (page - 1) * per_page),
    )
    title = "%s Scans" % view.title() if view != "all" else "All Scans"
    lines = [
        design.admin_signature(title)[0], design.ADMIN_RULE,
        design.display(title.upper()), "",
        design.field("Records", "%d · page %d/%d" % (total, page, pages)), "",
    ]
    kb = []
    for row in rows:
        glyph, _ = design.status_word(row.get("status"))
        lines.append(design.bullet("%s %s · %s · %s" % (
            glyph, row.get("job_id"), row.get("scan_type"), row.get("target"),
        )))
        lines.append(design.note(
            "  user %s · status %s · created %s · started %s · finished %s" % (
                row.get("user_telegram_id"), row.get("status"),
                str(row.get("created_at") or "-")[:16],
                str(row.get("started_at") or "-")[:16],
                str(row.get("finished_at") or "-")[:16],
            )
        ))
        kb.append([InlineKeyboardButton(
            "%s %s · %s" % (glyph, row.get("job_id"), str(row.get("target"))[:28]),
            callback_data="admin:ops:detail:%s" % row.get("job_id"),
        )])
    if not rows:
        lines.append(design.note("No scans match this view."))
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="admin:ops:list:%s:%d" % (view, page - 1)))
    if page < pages:
        nav.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="admin:ops:list:%s:%d" % (view, page + 1)))
    if nav:
        kb.append(nav)
    kb.append([InlineKeyboardButton((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), callback_data="admin:ops:list:%s:%d" % (view, page))])
    kb.append(admin_export_row("scans", view))
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:scans", kb))


async def show_scan_detail(q, tg_id, job_id):
    db = await get_db()
    row = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id=?", (job_id,))
    if not row:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Scan Not Found"), "",
            design.warning("No scan has that reference."),
        ]), submenu_kb("admin:sec:scans", []))
        return
    try:
        result = json.loads(row.get("result_json") or "{}")
    except Exception:
        result = {}
    elapsed = "-"
    try:
        from datetime import datetime
        start = datetime.fromisoformat(str(row.get("started_at") or row.get("created_at")).replace("Z", "+00:00"))
        end = datetime.fromisoformat(str(row.get("finished_at")).replace("Z", "+00:00")) if row.get("finished_at") else None
        if end:
            elapsed = _duration((end - start).total_seconds())
    except Exception:
        pass
    report_row = await db.fetchone(
        "SELECT report_id, format, status FROM report_records WHERE reference=? "
        "ORDER BY id DESC LIMIT 1", (row.get("job_id"),),
    )
    lines = [
        design.admin_signature("Scan Detail")[0], design.ADMIN_RULE,
        design.display("SCAN DETAIL"), "",
        design.field("Scan ID", row.get("job_id")),
        design.field("Target", row.get("target")),
        design.field("Scan type", row.get("scan_type")),
        design.field("Requesting user", row.get("user_telegram_id")),
        design.field("Status", row.get("status")),
        design.field("Submission time", str(row.get("created_at") or "-")[:19]),
        design.field("Start time", str(row.get("started_at") or "-")[:19]),
        design.field("Completion time", str(row.get("finished_at") or "-")[:19]),
        design.field("Duration", elapsed),
        design.field("Worker reference", row.get("worker_id") or "-"),
        design.field("Report reference", (report_row or {}).get("report_id") or "-"),
        design.field("Mode", row.get("mode") or "-"),
        design.field("Current stage", result.get("stage") or row.get("status")),
        design.field("Error", row.get("error") or "-"),
        design.field("Cancellation time", str(row.get("cancelled_at") or "-")[:19]),
        design.field("Cancelled by", row.get("cancelled_by") or "-"),
        "",
        design.note("Cancellation uses the cooperative stop signal and preserves history."),
    ]
    kb = []
    if str(row.get("status") or "").upper() in ("RUNNING", "STARTED"):
        kb.append([InlineKeyboardButton(
            (_emoji_get('navigation.cancel', '⛔') + " Cancel Scan"), callback_data="admin:ops:cancel:%s" % row.get("job_id"),
        )])
    if str(row.get("status") or "").upper() in ("FAILED", "ERROR", "INTERRUPTED"):
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.retry_scan_a68b96', '🔁') + " Retry Scan"), callback_data="admin:ops:retry:%s" % row.get("job_id"),
        )])
    if str(row.get("status") or "").upper() in ("COMPLETED", "SUCCESS", "PARTIAL"):
        kb.append([
            InlineKeyboardButton((_emoji_get('ui.pdf_661174', '📕') + " PDF"), callback_data="export:%s:pdf" % row.get("job_id")),
            InlineKeyboardButton((_emoji_get('reports.txt', '📝') + " TXT"), callback_data="export:%s:txt" % row.get("job_id")),
        ])
        kb.append([
            InlineKeyboardButton((_emoji_get('reports.csv', '📊') + " CSV"), callback_data="export:%s:csv" % row.get("job_id")),
            InlineKeyboardButton((_emoji_get('ui.excel_11eb15', '📗') + " Excel"), callback_data="export:%s:xlsx" % row.get("job_id")),
        ])
    kb.append([
        InlineKeyboardButton(("%s Refresh" % _emoji_get("navigation.refresh", '🔄')), callback_data="admin:ops:detail:%s" % row.get("job_id")),
        InlineKeyboardButton((_emoji_get('ui.scan_list_cc4fd3', '📋') + " Scan List"), callback_data="admin:ops:list:all:1"),
    ])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:scans", kb))


async def cancel_scan_admin(q, tg_id, job_id):
    if not (await has_permission(tg_id, PERM_SCAN_CANCEL)
            or await has_permission(tg_id, PERM_SCAN_MGMT)):
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
            design.warning("This account lacks the required permission."),
        ]), submenu_kb("admin:sec:scans", []))
        return
    db = await get_db()
    job = await db.fetchone("SELECT scan_type FROM scan_jobs WHERE job_id=?", (job_id,))
    if not job:
        await show_scan_detail(q, tg_id, job_id)
        return
    action = {
        "HOST_SCAN": ACTION_CANCEL_HOST,
        "PORT_SCAN": ACTION_CANCEL_PORT,
        "DISCOVERY": ACTION_CANCEL_DISCOVERY,
    }.get(str(job.get("scan_type") or "").upper())
    if not action:
        # Photo, SNI and WebSocket jobs use the same cooperative flag.
        await db.update("scan_jobs", {
            "cancel_flag": 1, "cancelled_at": now_iso(), "cancelled_by": tg_id,
            "cancel_reason": "cancelled by administrator",
        }, "job_id=?", (job_id,))
        await log_audit(tg_id, "scan_cancelled", "scan_job", job_id, "admin cancellation")
        await show_scan_detail(q, tg_id, job_id)
        return
    outcome = await request_scan_cancel(job_id, tg_id, action)
    if not outcome.get("ok"):
        await log_audit(tg_id, "scan_cancel_failed", "scan_job", job_id,
                        str(outcome.get("reason")), severity="WARNING")
    await show_scan_detail(q, tg_id, job_id)


async def retry_scan_admin(q, tg_id, job_id):
    if not await has_permission(tg_id, PERM_SCAN_MGMT):
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
            design.warning("This account lacks the required permission."),
        ]), submenu_kb("admin:sec:scans", []))
        return
    from workers.scan_retry import enqueue_scan_retry
    queued, error = await enqueue_scan_retry(job_id, tg_id)
    if error or not queued:
        await _screen(q, "\n".join([
            design.admin_signature("Scan Retry")[0], design.ADMIN_RULE,
            design.display("RETRY NOT QUEUED"), "",
            design.field("Original scan", job_id),
            design.warning(error or "The retry could not be queued."),
        ]), submenu_kb("admin:sec:scans", [
            [InlineKeyboardButton((_emoji_get('ui.view_scan_f08d3a', '🖥️') + " View Scan"), callback_data="admin:ops:detail:%s" % job_id)],
        ]))
        return
    new_id = queued["job_id"]
    await log_audit(tg_id, "scan_requeued", "scan_job", new_id,
                    "worker retry queued from scan %s (background %s)" % (
                        job_id, queued.get("background_job_id") or "existing"))
    lines = [
        design.category(design.GLYPH["done"],
                        "Retry Already Queued" if queued.get("existing") else "Scan Retry Queued"),
        "",
        design.field("New Scan ID", new_id),
        design.field("Original scan", job_id),
        design.field("Status", queued.get("status") or "PENDING"),
        design.field("Background job", queued.get("background_job_id") or "existing worker job"),
    ]
    if not queued.get("existing"):
        lines += [design.note("The worker consumes this retry. The original scan history is preserved.")]
    await _screen(q, "\n".join(lines), InlineKeyboardMarkup([
        [InlineKeyboardButton((_emoji_get('ui.view_queued_scan_6c36ec', '🖥️') + " View Queued Scan"), callback_data="admin:ops:detail:%s" % new_id)],
        [InlineKeyboardButton((_emoji_get('ui.scan_list_cc4fd3', '📋') + " Scan List"), callback_data="admin:ops:list:all:1")],
        *[list(r) for r in feature_section_menu("scans", []).inline_keyboard],
    ]))


async def show_bulk_operations(q, tg_id):
    rows = await list_bulk_operations()
    lines = [
        design.admin_signature("Bulk Operations")[0], design.ADMIN_RULE,
        design.display("BULK OPERATIONS"), "",
    ]
    kb = []
    for row in rows:
        lines.append(design.bullet("%s · user %s · %s · total %s · completed %s · failed %s · cancelled %s" % (
            row.get("bulk_id"), row.get("user_telegram_id"), row.get("status"),
            row.get("total"), row.get("completed"), row.get("failed"), row.get("cancelled"),
        )))
        lines.append(design.note(
            "  accepted %s · rejected %s · queued %s · running %s" % (
                row.get("accepted"), row.get("rejected"), row.get("queued"), row.get("running"),
            )
        ))
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.label_7651d7', '📦') + " %s · %s") % (row.get("bulk_id"), row.get("status")),
            callback_data="admin:ops:bulk:%s" % row.get("bulk_id"),
        )])
    if not rows:
        lines.append(design.note("No bulk operations have been recorded yet."))
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:scans", kb))


async def show_bulk_detail(q, tg_id, bulk_id):
    db = await get_db()
    bulk = await db.fetchone("SELECT * FROM bulk_operations WHERE bulk_id=?", (bulk_id,))
    if not bulk:
        await show_bulk_operations(q, tg_id)
        return
    items = await bulletin_items(bulk_id)
    lines = [
        design.admin_signature("Bulk Operation")[0], design.ADMIN_RULE,
        design.display("BULK OPERATION"), "",
        design.field("Bulk reference", bulk.get("bulk_id")),
        design.field("Requesting user", bulk.get("user_telegram_id")),
        design.field("Status", bulk.get("status")),
        design.field("Submitted", bulk.get("total")),
        design.field("Accepted", bulk.get("accepted")),
        design.field("Rejected", bulk.get("rejected")),
        design.field("Queued", bulk.get("queued")),
        design.field("Running", bulk.get("running")),
        design.field("Completed", bulk.get("completed")),
        design.field("Failed", bulk.get("failed")),
        design.field("Cancelled", bulk.get("cancelled")),
        "",
    ]
    unresolved = [i for i in items if str(i.get("status") or "").upper() in ("QUEUED", "RUNNING")]
    if unresolved:
        lines.append(design.note("Unresolved items: %d. The bulk operation is not complete." % len(unresolved)))
    for item in items:
        glyph, _ = design.status_word(item.get("status"))
        lines.append(design.bullet("%s %s. %s · %s%s" % (
            glyph, item.get("item_number"), item.get("target"), item.get("status"),
            (" · " + str(item.get("scan_id"))) if item.get("scan_id") else "",
        )))
    kb = []
    for item in items:
        if item.get("scan_id"):
            kb.append([InlineKeyboardButton(
                (_emoji_get('ui.label_260375', '🖥️') + " %s · %s") % (item.get("scan_id"), str(item.get("target"))[:24]),
                callback_data="admin:ops:detail:%s" % item.get("scan_id"),
            )])
    kb.append([InlineKeyboardButton((_emoji_get('ui.all_bulk_operations_acc8eb', '📦') + " All Bulk Operations"), callback_data="admin:ops:bulk")])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:scans", kb))


async def show_workers(q, tg_id):
    rows = await list_workers()
    lines = [
        design.admin_signature("Worker Management")[0], design.ADMIN_RULE,
        design.display("WORKER MANAGEMENT"), "",
        design.note("Worker records reflect actual heartbeats stored in the database."),
        "",
    ]
    if not rows:
        lines.append(design.note("No worker heartbeats have been recorded yet."))
    for row in rows:
        lines.append(design.bullet("%s · %s · %s · tasks %s · failures %s · heartbeat %s" % (
            row.get("worker_id"), row.get("name") or "-", row.get("status"),
            row.get("active_tasks"), row.get("failure_count"),
            str(row.get("last_heartbeat") or "-")[:19],
        )))
        if row.get("current_task"):
            lines.append(design.note("  current task: " + str(row.get("current_task"))))
    await _screen(q, "\n".join(lines), feature_section_menu("scans", [
        ((_emoji_get('ui.operation_failures_caf787', '🛠️') + " Operation Failures"), "admin:ops:failures"),
        ((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), "admin:ops:workers"),
        *admin_export_items("scans", "workers"),
    ]))


async def show_failures(q, tg_id):
    rows = await list_failures()
    lines = [
        design.admin_signature("Operation Failures")[0], design.ADMIN_RULE,
        design.display("OPERATION FAILURES"), "",
    ]
    if not rows:
        lines.append(design.note("No operational failures have been recorded."))
    for row in rows:
        lines.append(design.bullet("[%s] %s · %s · %s" % (
            row.get("category"), str(row.get("created_at") or "")[:19],
            row.get("reference_type") or "-", row.get("reference_id") or "-",
        )))
        lines.append(design.note("  %s" % row.get("message")))
        if row.get("diagnostic"):
            lines.append(design.note("  diagnostic: " + str(row.get("diagnostic"))[:200]))
    await _screen(q, "\n".join(lines), feature_section_menu("scans", [
        ((_emoji_get('ui.all_scans_1e5a31', '📋') + " All Scans"), "admin:ops:list:all:1"),
        ((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), "admin:ops:failures"),
        *admin_export_items("scans", "failures"),
    ]))
