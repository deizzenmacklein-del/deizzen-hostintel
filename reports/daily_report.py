"""Emoji-organised daily report, notification payload and action controls.

The daily report is delivered as a Telegram notification through the outbox.
Its action buttons are attached to that notification message.  A report is
saved once per owner and reporting date, so scheduler retries cannot create
duplicate report records or duplicate notification rows.
"""
import json
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.ui import design
from bot.ui.formatting import render
from config.settings import Config
from database.db import get_db, now_iso


def _zone():
    try:
        return ZoneInfo(str(getattr(Config, "TIMEZONE", "UTC") or "UTC"))
    except Exception:
        return timezone.utc


def _current(now=None):
    value = now or datetime.now(timezone.utc)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


async def _count(db, sql, params=()):
    row = await db.fetchone(sql, params)
    return int((row or {}).get("c") or 0)


async def collect_daily_stats(now=None):
    """Collect the real 24-hour and registry counts shown by the daily report."""
    db = await get_db()
    current = _current(now)
    cutoff = (current - timedelta(days=1)).isoformat()
    local = current.astimezone(_zone())
    scans_where = " FROM scan_jobs WHERE created_at >= ?"
    image_where = " FROM image_scans WHERE created_at >= ?"
    report_where = " FROM report_records WHERE created_at >= ?"
    return {
        "report_date": local.strftime("%Y-%m-%d"),
        "period_start": cutoff,
        "period_end": current.isoformat(),
        "period_label": "%s to %s (%s)" % (
            (current - timedelta(days=1)).astimezone(_zone()).strftime("%Y-%m-%d %H:%M"),
            local.strftime("%Y-%m-%d %H:%M"),
            local.tzname() or str(getattr(Config, "TIMEZONE", "UTC") or "UTC"),
        ),
        "generated_at": current.isoformat(),
        "total_users": await _count(db, "SELECT COUNT(*) c FROM users"),
        "approved_users": await _count(
            db, "SELECT COUNT(*) c FROM users WHERE state='APPROVED'",
        ),
        "pending_users": await _count(
            db, "SELECT COUNT(*) c FROM users WHERE state='PENDING'",
        ),
        "registry_hosts": await _count(
            db, "SELECT COUNT(*) c FROM registry_entries",
        ),
        "verified_hosts": await _count(
            db,
            "SELECT COUNT(*) c FROM registry_entries "
            "WHERE verification_status='VERIFIED' OR status='VERIFIED'",
        ),
        "unverified_hosts": await _count(
            db,
            "SELECT COUNT(*) c FROM registry_entries "
            "WHERE verification_status='UNVERIFIED'",
        ),
        "rejected_hosts": await _count(
            db,
            "SELECT COUNT(*) c FROM registry_entries "
            "WHERE verification_status='REJECTED' OR status='REJECTED'",
        ),
        "scans": await _count(db, "SELECT COUNT(*) c" + scans_where, (cutoff,)),
        "successful_scans": await _count(
            db,
            "SELECT COUNT(*) c" + scans_where
            + " AND status IN ('COMPLETED','SUCCESS')",
            (cutoff,),
        ),
        "incomplete_scans": await _count(
            db,
            "SELECT COUNT(*) c" + scans_where
            + " AND status IN ('PARTIAL','INTERRUPTED')",
            (cutoff,),
        ),
        "failed_scans": await _count(
            db,
            "SELECT COUNT(*) c" + scans_where
            + " AND status IN ('FAILED','ERROR')",
            (cutoff,),
        ),
        "cancelled_scans": await _count(
            db,
            "SELECT COUNT(*) c" + scans_where + " AND status='CANCELLED'",
            (cutoff,),
        ),
        "image_scans": await _count(
            db, "SELECT COUNT(*) c" + image_where, (cutoff,),
        ),
        "reports_ready": await _count(
            db,
            "SELECT COUNT(*) c" + report_where + " AND status='READY'",
            (cutoff,),
        ),
        "report_failures": await _count(
            db,
            "SELECT COUNT(*) c" + report_where + " AND status='FAILED'",
            (cutoff,),
        ),
        "discoveries": await _count(
            db,
            "SELECT COUNT(*) c FROM discovered_hosts WHERE discovered_at >= ?",
            (cutoff,),
        ),
        "outages": await _count(
            db,
            "SELECT COUNT(*) c FROM alerts WHERE alert_type='OUTAGE' "
            "AND created_at >= ?",
            (cutoff,),
        ),
        "recoveries": await _count(
            db,
            "SELECT COUNT(*) c FROM alerts WHERE alert_type='RECOVERY' "
            "AND created_at >= ?",
            (cutoff,),
        ),
        "registry_changes": await _count(
            db,
            "SELECT COUNT(*) c FROM registry_history WHERE changed_at >= ?",
            (cutoff,),
        ),
    }


def _safe_text(text):
    return str(text or "")


def build_daily_report(stats, report_id=None, delivery_status=None):
    """Return the complete plain-text daily report with standard emojis."""
    stats = stats or {}
    title = "📊 DAILY REPORT"
    lines = [
        design.BRAND,
        design.RULE,
        design.display(title),
        "",
        design.category("🔔", "Daily Report Notification"),
        design.field("📊 Report", "DEIZZEN HOSTINTEL daily summary"),
    ]
    if report_id:
        lines.append(design.field("🆔 Report reference", report_id))
    lines += [
        design.field(
            "📬 Delivery",
            delivery_status or "Telegram notification with report actions attached",
        ),
        "",
        design.category("📊", "Report Overview"),
        design.field(
            "🌐 Overview",
            "Daily operating summary for hosts, scans, discoveries and reports",
        ),
        "",
        design.category("📅", "Reporting Date and Period"),
        design.field("📅 Reporting date", _safe_text(stats.get("report_date")) or design.UNKNOWN),
        design.field("📅 Reporting period", _safe_text(stats.get("period_label")) or "Last 24 hours"),
        design.field("🕒 Generated at", _safe_text(stats.get("generated_at")) or now_iso()),
        "",
        design.category("🌐", "Host and Scanning Statistics"),
        design.field("👥 Total users", stats.get("total_users", 0)),
        design.field("✅ Approved users", stats.get("approved_users", 0)),
        design.field("🌐 Registry hosts", stats.get("registry_hosts", 0)),
        design.field("🖥️ Scans (24h)", stats.get("scans", 0)),
        design.field("🖼️ Image scans (24h)", stats.get("image_scans", 0)),
        design.field("🔎 Discovered hosts (24h)", stats.get("discoveries", 0)),
        design.field("🗂️ Registry changes (24h)", stats.get("registry_changes", 0)),
        "",
        design.category("✅", "Successful or Verified Results"),
        design.field("✅ Successful scans (24h)", stats.get("successful_scans", 0)),
        design.field("✅ Verified hosts", stats.get("verified_hosts", 0)),
        design.field("📄 Reports ready (24h)", stats.get("reports_ready", 0)),
        design.field("🔄 Recoveries (24h)", stats.get("recoveries", 0)),
        "",
        design.category("⚠️", "Warnings and Incomplete Results"),
        design.field("⚠️ Incomplete scans (24h)", stats.get("incomplete_scans", 0)),
        design.field("⚠️ Unverified hosts", stats.get("unverified_hosts", 0)),
        design.field("⚠️ Outages (24h)", stats.get("outages", 0)),
        design.field("⏳ Pending access requests", stats.get("pending_users", 0)),
        design.field("🛑 Cancelled scans (24h)", stats.get("cancelled_scans", 0)),
        "",
        design.category("❌", "Failed or Rejected Results"),
        design.field("❌ Failed scans (24h)", stats.get("failed_scans", 0)),
        design.field("❌ Failed reports (24h)", stats.get("report_failures", 0)),
        design.field("❌ Rejected hosts", stats.get("rejected_hosts", 0)),
        "",
        design.category("📈", "Relevant Summaries and Statistics"),
        design.field(
            "📈 Completion summary",
            "%d successful · %d incomplete · %d failed · %d cancelled"
            % (
                int(stats.get("successful_scans") or 0),
                int(stats.get("incomplete_scans") or 0),
                int(stats.get("failed_scans") or 0),
                int(stats.get("cancelled_scans") or 0),
            ),
        ),
        design.field(
            "📈 Host verification summary",
            "%d verified · %d unverified · %d rejected"
            % (
                int(stats.get("verified_hosts") or 0),
                int(stats.get("unverified_hosts") or 0),
                int(stats.get("rejected_hosts") or 0),
            ),
        ),
        design.field(
            "📈 Activity summary",
            "%d discoveries · %d registry changes · %d reports ready"
            % (
                int(stats.get("discoveries") or 0),
                int(stats.get("registry_changes") or 0),
                int(stats.get("reports_ready") or 0),
            ),
        ),
        design.note("📊 Every value is calculated from stored database records."),
    ]
    lines.extend(design.footer())
    return "\n".join(lines)


def report_markup(report_id):
    """Action buttons attached directly to the daily report notification."""
    rows = [
        [
            InlineKeyboardButton(
                "📊 View Full Summary", callback_data="daily:view:%s" % report_id,
            ),
            InlineKeyboardButton(
                "📥 Download Report", callback_data="daily:download:%s" % report_id,
            ),
        ],
        [
            InlineKeyboardButton("🔔 Open Notifications", callback_data="notif:MENU"),
            InlineKeyboardButton("🏠 Return to Dashboard", callback_data="user:menu"),
        ],
    ]
    return InlineKeyboardMarkup(rows)


def document_markup(report_id):
    """Action buttons attached directly to a delivered daily report file."""
    rows = [
        [
            InlineKeyboardButton(
                "📊 View Daily Report", callback_data="daily:view:%s" % report_id,
            ),
            InlineKeyboardButton("🏠 Return to Dashboard", callback_data="user:menu"),
        ],
        [
            InlineKeyboardButton("🔔 Open Notifications", callback_data="notif:MENU"),
        ],
    ]
    return InlineKeyboardMarkup(rows)


def serialize_markup(markup):
    """Convert Telegram inline markup to a JSON-safe outbox payload value."""
    if markup is None:
        return None
    rows = markup.inline_keyboard if hasattr(markup, "inline_keyboard") else markup
    result = []
    for row in rows or []:
        out = []
        for button in row:
            item = {
                "text": getattr(button, "text", ""),
                "callback_data": getattr(button, "callback_data", None),
            }
            if item["callback_data"] is None:
                item.pop("callback_data")
            out.append(item)
        result.append(out)
    return result


def _report_id(owner_id, report_date):
    return "DAILY-%s-%s" % (str(report_date).replace("-", ""), owner_id)


def _preview_id(owner_id, report_date):
    return "DAILY-PREVIEW-%s-%s" % (
        str(report_date).replace("-", ""), owner_id,
    )


async def build_daily_preview(owner_id, now=None):
    """Build the current daily report in memory for an owner-only preview.

    This does not save a daily report row, add a notification, or queue an
    outbox message.  The scheduled 9:00 AM report therefore remains unchanged.
    """
    stats = await collect_daily_stats(now)
    report_id = _preview_id(owner_id, stats["report_date"])
    return {
        "report_id": report_id,
        "owner_telegram_id": int(owner_id),
        "report_date": stats["report_date"],
        "period_start": stats["period_start"],
        "period_end": stats["period_end"],
        "text": build_daily_report(
            stats, report_id=report_id,
            delivery_status="Owner-only preview; no scheduled notification sent",
        ),
        "stats_json": json.dumps(stats),
        "created_at": now_iso(),
    }


async def get_or_create_daily_report(owner_id, now=None):
    """Return one persisted daily report for this owner and date."""
    stats = await collect_daily_stats(now)
    report_id = _report_id(owner_id, stats["report_date"])
    db = await get_db()
    existing = await db.fetchone(
        "SELECT * FROM daily_reports WHERE report_id=?", (report_id,),
    )
    if existing:
        return existing, stats
    text = build_daily_report(stats, report_id=report_id)
    row = {
        "report_id": report_id,
        "owner_telegram_id": int(owner_id),
        "report_date": stats["report_date"],
        "period_start": stats["period_start"],
        "period_end": stats["period_end"],
        "text": text,
        "stats_json": json.dumps(stats),
        "created_at": now_iso(),
    }
    await db.insert("daily_reports", row)
    saved = await db.fetchone(
        "SELECT * FROM daily_reports WHERE report_id=?", (report_id,),
    )
    return saved, stats


async def get_daily_report(report_id, owner_id):
    db = await get_db()
    return await db.fetchone(
        "SELECT * FROM daily_reports WHERE report_id=? AND owner_telegram_id=?",
        (str(report_id or ""), int(owner_id)),
    )


async def report_text(report_row):
    """Render the saved report text, with the stored stats as a fallback."""
    if not report_row:
        return ""
    text = report_row.get("text")
    if text:
        return text
    try:
        stats = json.loads(report_row.get("stats_json") or "{}")
    except Exception:
        stats = {}
    return build_daily_report(stats, report_id=report_row.get("report_id"))


async def deliver_daily_report(owner_id, now=None):
    """Create the daily report and enqueue its Telegram notification.

    The outbox worker sends one new notification message with the report
    controls attached.  It never edits the dashboard message.  The
    notification ID is deterministic per owner and reporting date, so repeated
    scheduler ticks or retries reuse the same outbox row.
    """
    from notifications.notification_queue import enqueue_notification
    from notifications import centre

    report_row, _stats = await get_or_create_daily_report(owner_id, now=now)
    report_id = report_row["report_id"]
    report_date = report_row["report_date"]
    text = await report_text(report_row)
    markup = report_markup(report_id)
    payload = {
        "target": "daily_report:%s:%s" % (owner_id, report_date),
        "text": text,
        "parse_mode": "HTML",
        "reply_markup": serialize_markup(markup),
        "daily_report_id": report_id,
    }
    notification_id = "daily_report:%s:%s" % (owner_id, report_date)
    try:
        await centre.add(
            int(owner_id), centre.SYSTEM, "daily_report",
            subject="Daily report · %s" % report_date,
            detail="Emoji-organised daily summary ready with report actions.",
            dedupe_key=notification_id,
            ref_type="daily_report", ref_id=report_id,
        )
    except Exception:
        pass
    await enqueue_notification(
        int(owner_id), "DAILY_REPORT", payload, notification_id=notification_id,
    )
    return {
        "report_id": report_id,
        "report_date": report_date,
        "notification_id": notification_id,
        "text": text,
        "markup": markup,
    }


def report_file(report_row, text=None):
    """Return ``(bytes, filename)`` for the daily report PDF file."""
    from reports.branding import export_text
    from reports.pdf_report import text_report_pdf
    body = export_text(text or _safe_text(report_row.get("text")))
    report_date = _safe_text(report_row.get("report_date") or "report")
    filename = "daily-report-%s.pdf" % report_date
    doc = text_report_pdf(
        "DAILY REPORT", body, target=report_date,
        reference=report_row.get("report_id"), scan_type="Daily Report",
    )
    return doc, filename


def rendered_report(report_text_value):
    return render(report_text_value)
