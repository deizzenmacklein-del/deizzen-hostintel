"""SNI analysis command."""
from bot.ui.emoji import get as _emoji_get
import logging
from telegram import Update
from telegram.ext import ContextTypes
from bot.middleware.auth_middleware import check_user_access
from security.auth import is_admin
from security.lockdown import is_lockdown_active
from database.db import get_db, now_iso
from scanner.sni_analyzer.sni_analyzer import analyze_sni, format_sni_report
from bot.scan_cache import store_scan
from bot.keyboards.scan_nav_kb import scan_result_menu
from bot.keyboards.user_kb import back_to_user_menu
from bot.ui import design
from bot.ui.formatting import render, render_pages
from bot.ui.replies import denied, usage
from bot.handlers.scan_ref import new_scan_ref
from workers.foreground_jobs import register_foreground_job, unregister_foreground_job
from bot.services.cancel_service import await_with_cancel, is_scan_cancelled_async

logger = logging.getLogger(__name__)


def _job_id():
    return new_scan_ref()


async def sni_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    args = context.args
    if not args:
        text = update.message.text or ""
        parts = text.split(None, 1)
        target = parts[1].strip() if len(parts) > 1 else ""
    else:
        target = " ".join(args)
    if not target:
        await usage(update, "/sni <hostname> [dest_ip]")
        return
    parts = target.split()
    hostname = parts[0]
    dest_ip = parts[1] if len(parts) > 1 else None
    if ":" in hostname and not hostname.startswith("http"):
        h, _, ip = hostname.partition(":")
        if ip and all(c.isdigit() or c == "." for c in ip):
            hostname = h
            dest_ip = ip
    job_id = _job_id()
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": job_id, "user_telegram_id": tg_id, "scan_type": "SNI_SCAN",
        "target": target, "status": "RUNNING", "mode": "auto", "created_at": now_iso(), "started_at": now_iso(),
    })
    register_foreground_job(job_id)
    running = [
        design.category((_emoji_get('ui.glyph_satellite_5fbd2b', '🛰️')), "SNI Analysis Running"), "",
        design.field("Hostname", hostname),
        design.field("Destination IP", dest_ip or "resolved automatically"),
        design.field("Scan ID", job_id),
    ]
    msg = await update.message.reply_text(render("\n".join(running)), parse_mode="HTML")
    try:
        from diagnostics.executor import run_diagnostic
        cancelled, r = await await_with_cancel(
            run_diagnostic(analyze_sni, hostname, dest_ip=dest_ip), db, job_id,
        )
        if cancelled:
            update_data = {
                "status": "CANCELLED", "finished_at": now_iso(),
                "error": "Cancelled by request; partial results preserved.",
            }
            if r is not None:
                try:
                    import json as _json
                    update_data["result_json"] = _json.dumps(r)
                except Exception as e:
                    logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
            await db.update("scan_jobs", update_data, "job_id=?", (job_id,))
            try:
                from notifications.centre import notify_scan_lifecycle
                await notify_scan_lifecycle(tg_id, job_id, "SNI_SCAN", target, "CANCELLED")
            except Exception as e:
                logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
            await msg.edit_text(
                render("\n".join([
                    design.category(design.GLYPH["warning"], "SNI Analysis Cancelled"), "",
                    design.field("Hostname", hostname),
                    design.field("Scan ID", job_id),
                    design.note("Partial results were kept."),
                ])),
                parse_mode="HTML",
            )
            return
        report = format_sni_report(r)
        await db.insert("sni_results", {
            "job_id": job_id, "hostname": hostname, "dest_ip": r.get("dest_ip"),
            "tls_version": r.get("tls_version"), "cipher_suite": r.get("cipher_suite"),
            "cert_subject": r.get("cert_subject"), "cert_issuer": r.get("cert_issuer"),
            "cert_not_before": r.get("cert_not_before"), "cert_not_after": r.get("cert_not_after"),
            "cert_san": str(r.get("cert_san")), "cert_trusted": 1 if r.get("trusted") else 0,
            "hostname_match": 1 if r.get("hostname_match") else 0,
            "handshake_latency_ms": r.get("latency_ms"),
            "protocols_tested": str(r.get("protocols_tested")),
            "websocket_basic": str(r.get("websocket_basic")),
            "scanned_at": now_iso(),
        })
        await db.update("scan_jobs", {"status": "COMPLETED", "finished_at": now_iso(), "result_summary": report[:500]}, "job_id=?", (job_id,))
        try:
            from notifications.centre import notify_scan_lifecycle
            await notify_scan_lifecycle(tg_id, job_id, "SNI_SCAN", target, "COMPLETED")
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
        store_scan(job_id, "SNI_SCAN", r, report, summary=None, user_id=tg_id)
        try:
            import json as _json
            await db.update("scan_jobs", {"result_json": _json.dumps(r)}, "job_id=?", (job_id,))
        except Exception as e:
            logger.error("result_json store failed: %s", e)
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["done"], "Analysis Complete"), "",
                design.field("Hostname", hostname),
                design.field("Scan ID", job_id),
            ])),
            parse_mode="HTML",
        )
        from bot.handlers.scan_nav import summary_for
        pages = render_pages(summary_for("SNI_SCAN", r))
        for i, page in enumerate(pages):
            last = i == len(pages) - 1
            await update.message.reply_text(
                page, parse_mode="HTML",
                reply_markup=scan_result_menu(job_id, "SNI_SCAN") if last else None,
            )
    except Exception as e:
        if await is_scan_cancelled_async(db, job_id):
            logger.info("sni scan %s ended after cancellation", job_id)
            await db.update(
                "scan_jobs",
                {"status": "CANCELLED", "finished_at": now_iso(),
                 "error": "Cancelled by request; partial results preserved."},
                "job_id=?", (job_id,),
            )
            try:
                from notifications.centre import notify_scan_lifecycle
                await notify_scan_lifecycle(tg_id, job_id, "SNI_SCAN", target, "CANCELLED")
            except Exception as e:
                logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
            await msg.edit_text(
                render("\n".join([
                    design.category(design.GLYPH["warning"], "SNI Analysis Cancelled"), "",
                    design.field("Hostname", hostname),
                    design.field("Scan ID", job_id),
                    design.note("Partial results were kept."),
                ])),
                parse_mode="HTML",
            )
            return
        logger.exception("sni failed")
        await db.update("scan_jobs", {"status": "FAILED", "finished_at": now_iso(), "error": str(e)}, "job_id=?", (job_id,))
        try:
            from notifications.centre import notify_scan_lifecycle
            await notify_scan_lifecycle(tg_id, job_id, "SNI_SCAN", target, "FAILED")
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "SNI Analysis Failed"), "",
                design.field("Scan ID", job_id),
                design.warning(str(e)[:300]),
            ])),
            parse_mode="HTML",
            reply_markup=back_to_user_menu(),
        )
    finally:
        unregister_foreground_job(job_id)
