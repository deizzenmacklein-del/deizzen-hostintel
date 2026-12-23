"""Durable scheduled-report execution for the running scheduler.

Duplicate prevention uses an atomic claim on the schedule row plus a unique
(schedule_id, scheduled_for) execution record.  Overdue occurrences after a
restart follow one documented policy: an occurrence less than 24 hours late
runs once (single catch-up); an older occurrence is recorded as SKIPPED and
the next future run is calculated.  Failed executions retry up to max_attempts
with a short delay.
"""
import io
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from database.db import get_db, now_iso
from reports import generation

logger = logging.getLogger(__name__)

GRACE_SECONDS = 24 * 3600
LOCK_SECONDS = 600
RETRY_DELAY_SECONDS = 300


def _now(value=None):
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    parsed = _parse(value)
    if parsed is None:
        raise ValueError("Invalid timestamp: %s" % value)
    return parsed


def _parse(value):
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso(value):
    return _now(value).isoformat()


def _time_parts(row):
    raw = str(row.get("time_of_day") or "09:00").strip()
    try:
        hh, mm = raw.split(":", 1)
        hour, minute = int(hh), int(mm)
        if not (0 <= hour <= 23 and 0 <= minute <= 59):
            raise ValueError
        return hour, minute
    except Exception:
        raise ValueError("Invalid time_of_day. Use HH:MM.")


def _zone(row):
    name = str(row.get("timezone") or "UTC").strip() or "UTC"
    try:
        return ZoneInfo(name)
    except Exception:
        raise ValueError("Invalid timezone: %s" % name)


def compute_next_run(row, after=None):
    """Calculate the next UTC run for a schedule in its local timezone.

    Local wall-clock time is combined with the zone on each candidate date.
    This keeps daily/weekly/monthly runs at the intended local hour across
    daylight-saving transitions instead of drifting by one hour.
    """
    frequency = str(row.get("frequency") or "WEEKLY").strip().upper()
    if frequency not in ("DAILY", "WEEKLY", "MONTHLY"):
        raise ValueError("Frequency must be DAILY, WEEKLY or MONTHLY.")
    tz = _zone(row)
    hour, minute = _time_parts(row)
    after_utc = _now(after)
    local_after = after_utc.astimezone(tz)
    try:
        day_of_week = int(row.get("day_of_week") if row.get("day_of_week") is not None else local_after.weekday())
    except (TypeError, ValueError):
        raise ValueError("Invalid day_of_week.")
    try:
        day_of_month = int(row.get("day_of_month") if row.get("day_of_month") is not None else 1)
    except (TypeError, ValueError):
        raise ValueError("Invalid day_of_month.")
    if not 0 <= day_of_week <= 6:
        raise ValueError("day_of_week must be 0..6.")
    if not 1 <= day_of_month <= 31:
        raise ValueError("day_of_month must be 1..31.")
    import calendar
    from datetime import date, time

    def candidate_on(day):
        local_dt = datetime.combine(day, time(hour, minute), tzinfo=tz)
        return local_dt.astimezone(timezone.utc)

    if frequency == "DAILY":
        day = local_after.date()
        candidate = candidate_on(day)
        if candidate <= after_utc:
            candidate = candidate_on(day + timedelta(days=1))
    elif frequency == "WEEKLY":
        day = local_after.date()
        ahead = (day_of_week - day.weekday()) % 7
        day = day + timedelta(days=ahead)
        candidate = candidate_on(day)
        if candidate <= after_utc:
            candidate = candidate_on(day + timedelta(days=7))
    else:
        base = local_after.date().replace(day=1)

        def month_candidate(month_start):
            last = calendar.monthrange(month_start.year, month_start.month)[1]
            return month_start.replace(day=min(day_of_month, last))

        candidate = candidate_on(month_candidate(base))
        if candidate <= after_utc:
            next_month = (base.replace(day=28) + timedelta(days=4)).replace(day=1)
            candidate = candidate_on(month_candidate(next_month))
    return candidate


async def compute_and_set_next_run(row, after=None):
    next_run = compute_next_run(row, after=after)
    db = await get_db()
    await db.update("scheduled_reports", {
        "next_run_at": next_run.isoformat(), "updated_at": now_iso(),
    }, "schedule_id=?", (row.get("schedule_id"),))
    return next_run


def _config_for(row):
    config = {}
    raw = row.get("config_json")
    if raw:
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, dict):
                config.update(loaded)
        except Exception:
            logger.warning("Invalid scheduled report config for %s", row.get("schedule_id"))
    config.update({
        "format": row.get("format") or config.get("format") or "pdf",
        "template_id": row.get("template_id") or config.get("template_id") or "default",
    })
    return config


def _recipient_ids(row):
    ids = []
    for part in str(row.get("recipients") or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            value = int(part)
        except ValueError:
            raise ValueError("Recipients must be numeric Telegram IDs.")
        if value not in ids:
            ids.append(value)
    return ids


async def _eligible_recipients(ids):
    from security.auth import get_user_state
    eligible, excluded = [], []
    for rid in ids:
        state = await get_user_state(rid)
        if state == "APPROVED":
            eligible.append(rid)
        else:
            excluded.append({"recipient": rid, "reason": state or "missing account"})
    return eligible, excluded


async def _claim(row, scheduled_for, token, now):
    db = await get_db()
    lock_until = (now + timedelta(seconds=LOCK_SECONDS)).isoformat()
    try:
        cur = await db.conn.execute(
            "UPDATE scheduled_reports SET claim_token=?, claimed_at=?, lock_expires_at=?, updated_at=? "
            "WHERE schedule_id=? AND enabled=1 AND next_run_at=? AND "
            "(claim_token IS NULL OR claim_token='' OR lock_expires_at IS NULL OR lock_expires_at < ?)",
            (token, now.isoformat(), lock_until, now_iso(),
             row.get("schedule_id"), row.get("next_run_at"), now.isoformat()),
        )
        await db.conn.commit()
        return cur.rowcount == 1
    except Exception:
        try:
            await db.conn.rollback()
        except Exception:
            pass
        raise


async def _release_claim(schedule_id, token):
    db = await get_db()
    await db.conn.execute(
        "UPDATE scheduled_reports SET claim_token=NULL, claimed_at=NULL, lock_expires_at=NULL "
        "WHERE schedule_id=? AND claim_token=?",
        (schedule_id, token),
    )
    await db.conn.commit()


async def _start_or_get_run(row, scheduled_for, token, now):
    db = await get_db()
    existing = await db.fetchone(
        "SELECT * FROM scheduled_report_runs WHERE schedule_id=? AND scheduled_for=?",
        (row.get("schedule_id"), scheduled_for),
    )
    if existing:
        status = str(existing.get("status") or "").upper()
        if status in ("COMPLETED", "SKIPPED"):
            return existing, False
        try:
            attempt = int(existing.get("attempt") or 1)
            max_attempts = int(row.get("max_attempts") or 3)
        except (TypeError, ValueError):
            attempt, max_attempts = 1, 3
        if status == "FAILED" and attempt >= max_attempts:
            return existing, False
        attempt += 1
        await db.update("scheduled_report_runs", {
            "status": "RUNNING", "attempt": attempt, "started_at": now.isoformat(),
            "finished_at": None, "error": None, "updated_at": now.isoformat(),
        }, "run_id=?", (existing.get("run_id"),))
        return await db.fetchone(
            "SELECT * FROM scheduled_report_runs WHERE run_id=?", (existing.get("run_id"),)
        ), True
    run_id = "SRUN-" + uuid.uuid4().hex[:12]
    await db.insert("scheduled_report_runs", {
        "run_id": run_id, "schedule_id": row.get("schedule_id"),
        "scheduled_for": scheduled_for, "trigger": "RETRY" if row.get("attempts") else "SCHEDULE",
        "status": "RUNNING", "attempt": 1, "execution_ref": run_id,
        "started_at": now.isoformat(), "created_at": now.isoformat(), "updated_at": now.isoformat(),
    })
    return await db.fetchone("SELECT * FROM scheduled_report_runs WHERE run_id=?", (run_id,)), True


async def _skip_overdue(row, scheduled_for, now):
    db = await get_db()
    run_id = "SRUN-" + uuid.uuid4().hex[:12]
    existing = await db.fetchone(
        "SELECT * FROM scheduled_report_runs WHERE schedule_id=? AND scheduled_for=?",
        (row.get("schedule_id"), scheduled_for),
    )
    if not existing:
        await db.insert("scheduled_report_runs", {
            "run_id": run_id, "schedule_id": row.get("schedule_id"),
            "scheduled_for": scheduled_for, "trigger": "RESTART_POLICY",
            "status": "SKIPPED", "attempt": 0, "execution_ref": run_id,
            "error": "Overdue more than 24 hours; skipped once and next run recalculated.",
            "started_at": now.isoformat(), "finished_at": now.isoformat(),
            "created_at": now.isoformat(), "updated_at": now.isoformat(),
        })
    try:
        next_run = compute_next_run(row, after=now)
    except ValueError as exc:
        await db.update("scheduled_reports", {
            "enabled": 0, "last_status": "INVALID", "last_error": str(exc)[:500],
            "retry_at": None, "updated_at": now_iso(),
        }, "schedule_id=?", (row.get("schedule_id"),))
        return {"schedule_id": row.get("schedule_id"), "status": "INVALID", "error": str(exc)}
    await db.update("scheduled_reports", {
        "next_run_at": next_run.isoformat(), "last_status": "SKIPPED",
        "last_error": "Overdue occurrence skipped under restart policy.",
        "retry_at": None, "attempts": 0, "updated_at": now_iso(),
    }, "schedule_id=?", (row.get("schedule_id"),))
    return {"schedule_id": row.get("schedule_id"), "status": "SKIPPED",
            "scheduled_for": scheduled_for, "next_run_at": next_run.isoformat()}


async def recover_scheduled_reports(now=None):
    """Release stale claims after a restart or crashed worker."""
    current = _now(now)
    db = await get_db()
    rows = await db.fetchall(
        "SELECT * FROM scheduled_reports WHERE claim_token IS NOT NULL AND lock_expires_at IS NOT NULL"
    )
    recovered = 0
    for row in rows:
        lock_until = _parse(row.get("lock_expires_at"))
        if lock_until and lock_until > current:
            continue
        await db.conn.execute(
            "UPDATE scheduled_reports SET claim_token=NULL, claimed_at=NULL, lock_expires_at=NULL "
            "WHERE schedule_id=? AND claim_token=?",
            (row.get("schedule_id"), row.get("claim_token")),
        )
        await db.conn.commit()
        runs = await db.fetchall(
            "SELECT * FROM scheduled_report_runs WHERE schedule_id=? AND status='RUNNING'",
            (row.get("schedule_id"),),
        )
        for run in runs:
            attempt = int(run.get("attempt") or 1)
            max_attempts = int(row.get("max_attempts") or 3)
            if attempt >= max_attempts:
                scheduled_for = run.get("scheduled_for")
                try:
                    next_run = compute_next_run(row, after=scheduled_for)
                    await db.update("scheduled_reports", {
                        "next_run_at": next_run.isoformat(), "last_status": "FAILED",
                        "last_error": "Interrupted execution reached max attempts.",
                        "retry_at": None, "updated_at": now_iso(),
                    }, "schedule_id=?", (row.get("schedule_id"),))
                except ValueError as exc:
                    await db.update("scheduled_reports", {
                        "enabled": 0, "last_status": "INVALID", "last_error": str(exc),
                        "updated_at": now_iso(),
                    }, "schedule_id=?", (row.get("schedule_id"),))
                await db.update("scheduled_report_runs", {
                    "status": "FAILED", "error": "Interrupted execution; max attempts reached.",
                    "finished_at": now_iso(), "updated_at": now_iso(),
                }, "run_id=?", (run.get("run_id"),))
            else:
                await db.update("scheduled_report_runs", {
                    "status": "FAILED", "error": "Interrupted execution; queued for retry.",
                    "finished_at": now_iso(), "updated_at": now_iso(),
                }, "run_id=?", (run.get("run_id"),))
                await db.update("scheduled_reports", {
                    "last_status": "RETRYING", "last_error": "Interrupted execution; queued for retry.",
                    "retry_at": current.isoformat(), "updated_at": now_iso(),
                }, "schedule_id=?", (row.get("schedule_id"),))
        recovered += 1
    return recovered


async def _deliver_report(row, run, result, recipients, now, bot=None):
    from bot.handlers.admin_messages import record_delivery, update_delivery
    db = await get_db()
    run_id = run.get("run_id")
    report_id = result["report_id"]
    filename = result["filename"]
    delivered = failed = 0
    details = []
    for recipient in recipients:
        existing = await db.fetchone(
            "SELECT * FROM admin_messages WHERE broadcast_id=? AND recipient_telegram_id=? "
            "AND report_id=? AND status='DELIVERED' ORDER BY id DESC LIMIT 1",
            (run_id, recipient, report_id),
        )
        if existing:
            delivered += 1
            details.append({"recipient": recipient, "status": "DELIVERED", "duplicate_skipped": True})
            continue
        delivery = await record_delivery(
            row.get("created_by"), recipient,
            message_text=result["prepared"]["label"],
            document_name=filename, document_type="REPORT",
            scan_reference=result["reference"], attempts=1,
        )
        delivery_id = delivery["delivery_id"]
        await db.update("admin_messages", {
            "broadcast_id": run_id, "report_id": report_id,
            "message_type": "REPORT",
        }, "delivery_id=?", (delivery_id,))
        if not _bot_available(bot):
            await update_delivery(delivery_id, "FAILED", error="Telegram bot is not available.")
            failed += 1
            details.append({"recipient": recipient, "status": "FAILED",
                            "delivery_id": delivery_id, "error": "Telegram bot is not available."})
            continue
        try:
            sent = await bot.send_document(
                chat_id=recipient, document=result["doc"], filename=filename,
                caption=_scheduled_caption(row, run, result, filename),
                parse_mode="HTML", reply_markup=_scheduled_markup(),
            )
            message_id = getattr(sent, "message_id", None)
            await update_delivery(
                delivery_id, "DELIVERED",
                telegram_message_id=message_id,
            )
            try:
                from notifications.centre import SYSTEM, add
                await add(
                    recipient, SYSTEM, "report_ready",
                    subject="%s · %s" % (
                        row.get("name") or result["prepared"]["label"],
                        result["reference"],
                    ),
                    detail="Scheduled report delivered with attached controls.",
                    dedupe_key="scheduled_report:%s:%s" % (run_id, recipient),
                    ref_type="report", ref_id=report_id,
                )
            except Exception:
                pass
            delivered += 1
            details.append({"recipient": recipient, "status": "DELIVERED",
                            "delivery_id": delivery_id,
                            "message_id": message_id})
        except Exception as exc:
            await update_delivery(delivery_id, "FAILED", error=str(exc)[:400])
            failed += 1
            details.append({"recipient": recipient, "status": "FAILED",
                            "delivery_id": delivery_id, "error": str(exc)[:300]})
    return delivered, failed, details


def _scheduled_caption(row, run, result, filename):
    """Emoji notification caption attached to the report document."""
    from bot.ui import design
    from bot.ui.formatting import render
    daily = str(row.get("frequency") or "").upper() == "DAILY"
    lines = [
        design.category("🔔", "Daily Report Notification" if daily else "Scheduled Report Notification"),
        design.field("📊 Report", row.get("name") or result["prepared"]["label"]),
        design.field("📄 Type", result["prepared"]["label"]),
        design.field("🆔 Reference", result["reference"]),
        design.field("📅 Scheduled for", run.get("scheduled_for")),
        design.field("📄 File", filename),
        design.note("📋 Report action buttons are attached to this document."),
    ]
    return render("\n".join(lines))[:1024]


def _scheduled_markup():
    """Working existing report actions attached to the scheduled document."""
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("📚 My Reports", callback_data="user:reports"),
            InlineKeyboardButton("🏠 Main Dashboard", callback_data="user:menu"),
        ],
        [InlineKeyboardButton("🔔 Notifications", callback_data="notif:MENU")],
    ])


def _bot_available(bot):
    return bot is not None and callable(getattr(bot, "send_document", None))



async def _finish_success(row, run, result, recipients, delivered, failed, details, now):
    db = await get_db()
    status = "COMPLETED" if failed == 0 and delivered > 0 else "FAILED"
    error = None if status == "COMPLETED" else "One or more recipient deliveries failed."
    await db.update("scheduled_report_runs", {
        "status": "COMPLETED" if status == "COMPLETED" else "FAILED",
        "report_id": result.get("report_id"), "execution_ref": run.get("run_id"),
        "recipients_total": len(recipients), "delivered_count": delivered,
        "failed_count": failed, "error": error,
        "result_json": json.dumps({"recipients": details, "report_id": result.get("report_id")}),
        "finished_at": now.isoformat(), "updated_at": now.isoformat(),
    }, "run_id=?", (run.get("run_id"),))
    if status == "COMPLETED":
        scheduled_for = run.get("scheduled_for")
        try:
            next_run = compute_next_run(row, after=scheduled_for)
        except ValueError as exc:
            await db.update("scheduled_reports", {
                "enabled": 0, "last_status": "INVALID", "last_error": str(exc)[:500],
                "updated_at": now_iso(),
            }, "schedule_id=?", (row.get("schedule_id"),))
            return {"schedule_id": row.get("schedule_id"), "run_id": run.get("run_id"),
                    "status": "INVALID", "error": str(exc)}
        await db.update("scheduled_reports", {
            "last_run_at": now.isoformat(), "last_status": "COMPLETED",
            "last_error": None, "last_execution_ref": run.get("run_id"),
            "last_report_id": result.get("report_id"), "next_run_at": next_run.isoformat(),
            "retry_at": None, "attempts": 0, "updated_at": now_iso(),
        }, "schedule_id=?", (row.get("schedule_id"),))
        return {"schedule_id": row.get("schedule_id"), "run_id": run.get("run_id"),
                "status": "COMPLETED", "report_id": result.get("report_id"),
                "delivered": delivered, "failed": failed,
                "next_run_at": next_run.isoformat()}
    # Delivery failure follows the same retry/advance policy as generation.
    return await _schedule_failure(row, run, error, now, report_id=result.get("report_id"),
                                   delivered=delivered, failed=failed, details=details)


async def _schedule_failure(row, run, error, now, report_id=None, delivered=0, failed=0, details=None):
    db = await get_db()
    try:
        max_attempts = max(1, int(row.get("max_attempts") or 3))
    except (TypeError, ValueError):
        max_attempts = 3
    attempt = int(run.get("attempt") or 1)
    retry = attempt < max_attempts
    await db.update("scheduled_report_runs", {
        "status": "RETRYING" if retry else "FAILED",
        "report_id": report_id, "execution_ref": run.get("run_id"),
        "recipients_total": len(details or []), "delivered_count": delivered,
        "failed_count": failed, "error": str(error)[:500],
        "result_json": json.dumps({"recipients": details or []}),
        "finished_at": now.isoformat(), "updated_at": now.isoformat(),
    }, "run_id=?", (run.get("run_id"),))
    if retry:
        await db.update("scheduled_reports", {
            "last_run_at": now.isoformat(), "last_status": "RETRYING",
            "last_error": str(error)[:500], "last_execution_ref": run.get("run_id"),
            "last_report_id": report_id, "attempts": attempt,
            "retry_at": (now + timedelta(seconds=RETRY_DELAY_SECONDS)).isoformat(),
            "updated_at": now_iso(),
        }, "schedule_id=?", (row.get("schedule_id"),))
        return {"schedule_id": row.get("schedule_id"), "run_id": run.get("run_id"),
                "status": "RETRYING", "error": str(error)[:300], "report_id": report_id}
    scheduled_for = run.get("scheduled_for")
    try:
        next_run = compute_next_run(row, after=scheduled_for)
        await db.update("scheduled_reports", {
            "last_run_at": now.isoformat(), "last_status": "FAILED",
            "last_error": str(error)[:500], "last_execution_ref": run.get("run_id"),
            "last_report_id": report_id, "next_run_at": next_run.isoformat(),
            "retry_at": None, "attempts": 0, "updated_at": now_iso(),
        }, "schedule_id=?", (row.get("schedule_id"),))
        return {"schedule_id": row.get("schedule_id"), "run_id": run.get("run_id"),
                "status": "FAILED", "error": str(error)[:300], "report_id": report_id,
                "next_run_at": next_run.isoformat()}
    except ValueError as exc:
        await db.update("scheduled_reports", {
            "enabled": 0, "last_status": "INVALID", "last_error": str(exc)[:500],
            "retry_at": None, "updated_at": now_iso(),
        }, "schedule_id=?", (row.get("schedule_id"),))
        return {"schedule_id": row.get("schedule_id"), "run_id": run.get("run_id"),
                "status": "INVALID", "error": str(exc)}


async def _execute_claimed(row, run, token, now, bot=None):
    db = await get_db()
    config = _config_for(row)
    report_type = row.get("report_type") or config.get("report_type") or "CONSOLIDATED"
    fmt = str(config.get("format") or "pdf").lower()
    if fmt == "txt":
        # TXT downloads were removed.  A legacy schedule keeps working by
        # producing the equivalent PDF report instead.
        fmt = "pdf"
    config["format"] = fmt
    scope = row.get("scope") or "all"
    try:
        recipients = _recipient_ids(row)
    except ValueError as exc:
        recipients = []
        recipient_error = str(exc)
    else:
        recipient_error = None
    # Validate schedule fields before generation so a malformed schedule never
    # creates an endless retry loop.
    try:
        _zone(row)
        _time_parts(row)
        frequency = str(row.get("frequency") or "").upper()
        if frequency not in ("DAILY", "WEEKLY", "MONTHLY"):
            raise ValueError("Frequency must be DAILY, WEEKLY or MONTHLY.")
    except ValueError as exc:
        await db.update("scheduled_report_runs", {
            "status": "FAILED", "error": str(exc)[:500],
            "finished_at": now.isoformat(), "updated_at": now.isoformat(),
        }, "run_id=?", (run.get("run_id"),))
        await db.update("scheduled_reports", {
            "enabled": 0, "last_status": "INVALID", "last_error": str(exc)[:500],
            "last_run_at": now.isoformat(), "retry_at": None, "updated_at": now_iso(),
        }, "schedule_id=?", (row.get("schedule_id"),))
        return {"schedule_id": row.get("schedule_id"), "run_id": run.get("run_id"),
                "status": "INVALID", "error": str(exc)}
    error = recipient_error
    if not error and not recipients:
        error = "No recipients are configured."
    eligible, excluded = ([], []) if error else await _eligible_recipients(recipients)
    if not error and not eligible:
        error = "No configured recipient is eligible (APPROVED and not blocked, suspended or rejected)."
    if error:
        return await _schedule_failure(row, run, error, now)
    result = await generation.generate_and_record(
        row.get("created_by"), report_type, fmt, scope, config,
        owner_id=row.get("created_by"), schedule_id=row.get("schedule_id"),
    )
    if not result.get("ok"):
        return await _schedule_failure(row, run, result.get("error") or "Report generation failed.", now)
    delivered, failed, details = await _deliver_report(row, run, result, eligible, now, bot=bot)
    for item in excluded:
        details.append({"recipient": item["recipient"], "status": "EXCLUDED",
                        "reason": item["reason"]})
    try:
        from security.audit import log_audit
        await log_audit(row.get("created_by"), "scheduled_report_executed", "schedule",
                        row.get("schedule_id"),
                        "run=%s report=%s delivered=%d failed=%d" % (
                            run.get("run_id"), result.get("report_id"), delivered, failed))
    except Exception:
        pass
    return await _finish_success(row, run, result, eligible, delivered, failed, details, now)


async def process_due_scheduled_reports(bot=None, now=None, max_runs=20):
    """Claim and execute due schedules.  Safe for concurrent scheduler ticks."""
    current = _now(now)
    await recover_scheduled_reports(now=current)
    db = await get_db()
    rows = await db.fetchall(
        "SELECT * FROM scheduled_reports WHERE enabled=1 ORDER BY id ASC"
    )
    results = []
    for row in rows:
        if len(results) >= max_runs:
            break
        retry_at = _parse(row.get("retry_at"))
        if retry_at and retry_at > current:
            continue
        scheduled_for = row.get("next_run_at")
        next_dt = _parse(scheduled_for)
        if next_dt is None:
            try:
                next_dt = await compute_and_set_next_run(row, after=current)
                continue
            except ValueError as exc:
                await db.update("scheduled_reports", {
                    "enabled": 0, "last_status": "INVALID",
                    "last_error": str(exc)[:500], "updated_at": now_iso(),
                }, "schedule_id=?", (row.get("schedule_id"),))
                results.append({"schedule_id": row.get("schedule_id"),
                                "status": "INVALID", "error": str(exc)})
                continue
        if next_dt > current:
            continue
        try:
            _zone(row)
            _time_parts(row)
            frequency = str(row.get("frequency") or "").upper()
            if frequency not in ("DAILY", "WEEKLY", "MONTHLY"):
                raise ValueError("Frequency must be DAILY, WEEKLY or MONTHLY.")
        except ValueError as exc:
            await db.update("scheduled_reports", {
                "enabled": 0, "last_status": "INVALID",
                "last_error": str(exc)[:500], "updated_at": now_iso(),
            }, "schedule_id=?", (row.get("schedule_id"),))
            results.append({"schedule_id": row.get("schedule_id"),
                            "status": "INVALID", "error": str(exc)})
            continue
        if (current - next_dt).total_seconds() > GRACE_SECONDS:
            results.append(await _skip_overdue(row, scheduled_for, current))
            continue
        token = "CLAIM-" + uuid.uuid4().hex[:16]
        if not await _claim(row, scheduled_for, token, current):
            continue
        try:
            run, should_run = await _start_or_get_run(row, scheduled_for, token, current)
            if not should_run:
                # The occurrence already completed; advance without
                # sending a duplicate.
                try:
                    next_run = compute_next_run(row, after=scheduled_for)
                    await db.update("scheduled_reports", {
                        "next_run_at": next_run.isoformat(), "retry_at": None,
                        "attempts": 0, "updated_at": now_iso(),
                    }, "schedule_id=?", (row.get("schedule_id"),))
                except ValueError:
                    pass
                results.append({"schedule_id": row.get("schedule_id"),
                                "run_id": run.get("run_id"), "status": "DUPLICATE_SKIPPED"})
                continue
            outcome = await _execute_claimed(row, run, token, current, bot=bot)
            results.append(outcome)
        finally:
            await _release_claim(row.get("schedule_id"), token)
    return results
