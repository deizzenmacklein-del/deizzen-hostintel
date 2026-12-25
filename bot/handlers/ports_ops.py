"""Port scan command."""
import asyncio
import logging
from telegram import Update
from telegram.ext import ContextTypes
from bot.middleware.auth_middleware import check_user_access
from security.auth import is_admin
from security.lockdown import is_lockdown_active
from database.db import get_db, now_iso
from bot.ui import design
from bot.ui.formatting import render, render_pages
from bot.ui.replies import reply, denied, usage
from bot.handlers.scan_nav import exec_summary
from bot.keyboards.scan_nav_kb import scan_result_menu
from bot.keyboards.user_kb import back_to_user_menu, scan_running_kb
from bot.scan_cache import store_scan
from registry.registry import update_from_scan
from scanner.port_scanner.port_scanner import scan_ports
from intelligence.realtime import assess_freshness
from bot.handlers.scan_ref import new_scan_ref
from bot.services.cancel_service import is_scan_cancelled_async
from workers.foreground_jobs import register_foreground_job, unregister_foreground_job

logger = logging.getLogger(__name__)


def _job_id():
    return new_scan_ref()


async def ports_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    args = context.args
    target = " ".join(args) if args else ""
    if not target:
        text = update.message.text or ""
        parts = text.split(None, 1)
        target = parts[1].strip() if len(parts) > 1 else ""
    if not target:
        await usage(update, "/ports <host> [ports]")
        return
    host = target
    ports = None
    if " " in target:
        host, ports_str = target.split(None, 1)
        try:
            ports = [int(p.strip()) for p in ports_str.split(",") if p.strip()]
        except ValueError:
            ports = None
    if "://" in host:
        from urllib.parse import urlparse
        parsed_target = urlparse(host)
        host = parsed_target.hostname or host
    else:
        host = host.split("/")[0]
    if not host or any(ord(ch) < 32 or ch == " " for ch in host):
        await denied(update, "Use a hostname or IP address.", title="Invalid Target")
        return
    if ports is not None and any(p < 1 or p > 65535 for p in ports):
        await denied(update, "Use a port number from 1 to 65535.", title="Invalid Port")
        return

    from scanner.port_scanner.port_scanner import (
        configured_allowlist, format_port_report, summarize_port_results,
    )
    allowlist = configured_allowlist()
    rejected = [p for p in (ports or []) if p not in allowlist]
    if rejected:
        await reply(
            update, "Ports Not Allowed",
            [design.warning(f"Not in the allowlist and not probed: {rejected}")],
            emoji=design.GLYPH["warning"],
        )

    job_id = _job_id()
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": job_id, "user_telegram_id": tg_id, "scan_type": "PORT_SCAN",
        "target": host, "status": "RUNNING", "mode": "allowlist",
        "created_at": now_iso(), "started_at": now_iso(),
        "cancel_flag": 0, "cancelled_at": None, "cancelled_by": None, "cancel_reason": None,
    })
    register_foreground_job(job_id)
    running = [
        design.category(design.GLYPH["ports"], "Port Scan Running"), "",
        design.field("Target", host),
        design.field("Scan ID", job_id),
        design.note("Allowlisted ports only. Tap Cancel to stop this scan."),
    ]
    msg = await update.message.reply_text(
        render("\n".join(running)),
        parse_mode="HTML",
        reply_markup=scan_running_kb(job_id, "port"),
    )
    try:
        cancel_event = asyncio.Event()
        stop_monitor = asyncio.Event()

        async def _watch_cancel():
            while not stop_monitor.is_set():
                if await is_scan_cancelled_async(db, job_id):
                    cancel_event.set()
                    return
                await asyncio.sleep(0.4)

        monitor = asyncio.create_task(_watch_cancel())
        try:
            results = await scan_ports(
                host, ports=ports, cancel_check=cancel_event.is_set,
            )
        finally:
            stop_monitor.set()
            monitor.cancel()
            try:
                await monitor
            except (asyncio.CancelledError, Exception):
                pass
        was_cancelled = bool(
            cancel_event.is_set()
            or any(
                isinstance(result, dict) and result.get("error") == "scan cancelled"
                for result in results or []
            )
        )
        started_at = now_iso()
        scan = {
            "host": host,
            "target": host,
            "timestamp": started_at,
            "started_at": started_at,
            "completed_at": now_iso(),
            "data_class": "LIVE RESULT",
            "scan_mode": "FRESH DIRECT CHECKS",
            "status": "CANCELLED" if was_cancelled else "SUCCESS",
            "cancelled": was_cancelled,
            "ports": results,
            "allowlist": allowlist,
            "summary": summarize_port_results(results),
        }
        scan["freshness"] = assess_freshness(scan)
        scan["dns_state"] = {
            "state": "PORT EVIDENCE ONLY",
            "detail": "this scan tested allowlisted ports; it did not run DNS or HTTP analysis",
            "application_state": (
                f"OPEN ALLOWLISTED PORT(S): {scan['summary']['open_ports']}"
                if scan["summary"]["open_ports"] else "NO OPEN ALLOWLISTED PORT"
            ),
        }
        report = format_port_report(host, results, allowlist)
        if was_cancelled:
            report += (
                "\n\nSCAN CANCELLED: unfinished ports are NOT TESTED, not CLOSED.\n"
                "Completed port results above remain valid evidence."
            )
        summary = exec_summary(scan)
        await db.update("scan_jobs", {
            "status": "CANCELLED" if was_cancelled else "COMPLETED",
            "finished_at": now_iso(),
            "result_summary": report[:500],
        }, "job_id=?", (job_id,))
        try:
            from notifications.centre import notify_scan_lifecycle
            await notify_scan_lifecycle(
                tg_id, job_id, "PORT_SCAN", host,
                "CANCELLED" if was_cancelled else "COMPLETED",
            )
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
        store_scan(job_id, "PORT_SCAN", scan, report, summary=summary, user_id=tg_id)
        try:
            import json as _json
            await db.update("scan_jobs", {"result_json": _json.dumps(scan)}, "job_id=?", (job_id,))
        except Exception as e:
            logger.error("result_json store failed: %s", e)
        pages = render_pages(summary)
        await msg.edit_text(pages[0], parse_mode="HTML")
        for i, page in enumerate(pages):
            if i == 0:
                continue
            await update.message.reply_text(
                page, parse_mode="HTML",
                reply_markup=scan_result_menu(job_id, "PORT_SCAN") if i == len(pages) - 1 else None,
            )
        if len(pages) == 1:
            await msg.edit_text(pages[0], parse_mode="HTML", reply_markup=scan_result_menu(job_id, "PORT_SCAN"))
        # Partial, cancelled evidence is preserved but is not promoted as a
        # complete registry observation.
        try:
            if not was_cancelled:
                await update_from_scan(
                    scan, source="port_scan", submitted_by=tg_id,
                    submitted_username=getattr(update.effective_user, "username", None),
                    job_id=job_id,
                )
        except Exception as e:
            logger.error("registry port update failed: %s", e)

    except Exception as e:
        logger.exception("ports failed")
        await db.update("scan_jobs", {"status": "FAILED", "finished_at": now_iso(), "error": str(e)[:300]}, "job_id=?", (job_id,))
        try:
            from notifications.centre import notify_scan_lifecycle
            await notify_scan_lifecycle(tg_id, job_id, "PORT_SCAN", host, "FAILED")
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "Port Diagnostics Failed"), "",
                design.field("Scan ID", job_id),
                design.warning(str(e)[:300]),
            ])),
            parse_mode="HTML",
            reply_markup=back_to_user_menu(),
        )
    finally:
        unregister_foreground_job(job_id)
