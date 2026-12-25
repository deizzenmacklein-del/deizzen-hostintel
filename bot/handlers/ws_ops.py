"""WebSocket test command."""
from bot.ui.emoji import get as _emoji_get
import logging
from telegram import Update
from telegram.ext import ContextTypes
from bot.middleware.auth_middleware import check_user_access
from security.auth import is_admin
from security.lockdown import is_lockdown_active
from database.db import get_db, now_iso
from config.settings import Config
from bot.ui import design
from bot.ui.formatting import render, render_pages
from bot.ui.replies import denied, usage
from bot.keyboards.scan_nav_kb import scan_result_menu
from bot.keyboards.user_kb import back_to_user_menu
from bot.scan_cache import store_scan
from scanner.websocket_tester.websocket_tester import test_websocket, format_ws_report
from bot.handlers.scan_ref import new_scan_ref
from workers.foreground_jobs import register_foreground_job, unregister_foreground_job
from bot.services.cancel_service import await_with_cancel, is_scan_cancelled_async

logger = logging.getLogger(__name__)


def _job_id():
    return new_scan_ref()


async def ws_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    args = context.args
    if args:
        endpoint = " ".join(args)
    else:
        text = (getattr(update.effective_message, "text", None) or "")
        parts = text.split(None, 1)
        endpoint = parts[1].strip() if len(parts) > 1 else ""
    if not endpoint:
        # Show usage only when the user is allowed to use the feature.
        tg_id = update.effective_user.id
        if await is_lockdown_active() and not await is_admin(tg_id):
            await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
            return
        allowed, reason = await check_user_access(tg_id)
        if not allowed:
            await denied(update, f"Access not allowed: {reason}")
            return
        await usage(update, "/ws <endpoint>")
        return
    await ws_run(update, context, endpoint)


async def ws_run(update: Update, context: ContextTypes.DEFAULT_TYPE, endpoint):
    """Run one WebSocket test for a validated endpoint."""
    tg_id = update.effective_user.id
    message = getattr(update, "effective_message", None) or update.message
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    from bot.middleware.auth_middleware import rate_limit_check
    if not await rate_limit_check(tg_id, "scan"):
        await denied(update, "Rate limit exceeded. Try again later.", title="Rate Limit")
        return
    endpoint = str(endpoint or "").strip()
    if not endpoint or "://" not in endpoint:
        await message.reply_text(
            (_emoji_get('ui.send_websocket_endpoint_starting_ws_ccff75', '⚠️') + " Send a WebSocket endpoint starting with ws:// or wss://."),
            reply_markup=back_to_user_menu(),
        )
        return
    scheme = endpoint.split("://", 1)[0].lower()
    if scheme not in ("ws", "wss"):
        await message.reply_text(
            (_emoji_get('ui.endpoint_must_start_ws_wss_faf4ae', '⚠️') + " Endpoint must start with ws:// or wss://."),
            reply_markup=back_to_user_menu(),
        )
        return
    job_id = _job_id()
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": job_id, "user_telegram_id": tg_id, "scan_type": "WS_TEST",
        "target": endpoint, "status": "RUNNING", "mode": "auto", "created_at": now_iso(), "started_at": now_iso(),
    })
    register_foreground_job(job_id)
    running = [
        design.category((_emoji_get('ui.glyph_globe_with_meridians_c21061', '🌐')), "WebSocket Test Running"), "",
        design.field("Endpoint", endpoint),
        design.field("Scan ID", job_id),
    ]
    msg = await message.reply_text(render("\n".join(running)), parse_mode="HTML")
    try:
        cancelled, r = await await_with_cancel(test_websocket(endpoint), db, job_id)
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
                await notify_scan_lifecycle(tg_id, job_id, "WS_TEST", endpoint, "CANCELLED")
            except Exception as e:
                logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
            await msg.edit_text(
                render("\n".join([
                    design.category(design.GLYPH["warning"], "WebSocket Test Cancelled"), "",
                    design.field("Endpoint", endpoint),
                    design.field("Scan ID", job_id),
                    design.note("Partial results were kept."),
                ])),
                parse_mode="HTML",
            )
            return
        report = format_ws_report(r)
        await db.insert("websocket_results", {
            "job_id": job_id, "endpoint": endpoint, "protocol": r.get("scheme"),
            "dns_ok": 1 if r.get("dns_ok") else 0,
            "tcp_ok": 1 if r.get("tcp_ok") else 0,
            "tls_ok": 1 if r.get("tls_ok") else 0,
            "upgrade_ok": 1 if r.get("upgrade_ok") else 0,
            "handshake_ok": 1 if r.get("handshake_ok") else 0,
            "status_code": r.get("status_code"),
            "headers": str(r.get("headers")),
            "latency_ms": r.get("latency_ms"),
            "error": r.get("error"),
            "scanned_at": now_iso(),
        })
        await db.update("scan_jobs", {"status": "COMPLETED", "finished_at": now_iso(), "result_summary": report[:500]}, "job_id=?", (job_id,))
        try:
            from notifications.centre import notify_scan_lifecycle
            await notify_scan_lifecycle(tg_id, job_id, "WS_TEST", endpoint, "COMPLETED")
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
        store_scan(job_id, "WS_TEST", r, report, summary=None, user_id=tg_id)
        try:
            import json as _json
            await db.update("scan_jobs", {"result_json": _json.dumps(r)}, "job_id=?", (job_id,))
        except Exception as e:
            logger.error("result_json store failed: %s", e)
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["done"], "Test Complete"), "",
                design.field("Endpoint", endpoint),
                design.field("Scan ID", job_id),
            ])),
            parse_mode="HTML",
        )
        from bot.handlers.scan_nav import summary_for
        pages = render_pages(summary_for("WS_TEST", r))
        for i, page in enumerate(pages):
            last = i == len(pages) - 1
            await message.reply_text(
                page, parse_mode="HTML",
                reply_markup=scan_result_menu(job_id, "WS_TEST") if last else None,
            )
    except Exception as e:
        if await is_scan_cancelled_async(db, job_id):
            logger.info("ws scan %s ended after cancellation", job_id)
            await db.update(
                "scan_jobs",
                {"status": "CANCELLED", "finished_at": now_iso(),
                 "error": "Cancelled by request; partial results preserved."},
                "job_id=?", (job_id,),
            )
            try:
                from notifications.centre import notify_scan_lifecycle
                await notify_scan_lifecycle(tg_id, job_id, "WS_TEST", endpoint, "CANCELLED")
            except Exception as e:
                logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
            await msg.edit_text(
                render("\n".join([
                    design.category(design.GLYPH["warning"], "WebSocket Test Cancelled"), "",
                    design.field("Endpoint", endpoint),
                    design.field("Scan ID", job_id),
                    design.note("Partial results were kept."),
                ])),
                parse_mode="HTML",
            )
            return
        logger.exception("ws failed")
        await db.update("scan_jobs", {"status": "FAILED", "finished_at": now_iso(), "error": str(e)}, "job_id=?", (job_id,))
        try:
            from notifications.centre import notify_scan_lifecycle
            await notify_scan_lifecycle(tg_id, job_id, "WS_TEST", endpoint, "FAILED")
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "WebSocket Test Failed"), "",
                design.field("Scan ID", job_id),
                design.warning(str(e)[:300]),
            ])),
            parse_mode="HTML",
            reply_markup=back_to_user_menu(),
        )
    finally:
        unregister_foreground_job(job_id)
