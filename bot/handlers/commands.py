"""Command handlers for scans and features."""
import logging
import time
import uuid
from telegram import Update
from telegram.ext import ContextTypes
from bot.middleware.auth_middleware import check_user_access, rate_limit_check
from security.auth import is_admin, has_permission
from security.lockdown import is_lockdown_active
from database.db import get_db, now_iso, gen_id
from scanner.host_scanner.host_scanner import scan_host, format_host_report
from scanner.sni_analyzer.sni_analyzer import analyze_sni, format_sni_report
from scanner.websocket_tester.websocket_tester import test_websocket, format_ws_report
from discovery.recursive_discovery.recursive_discovery import recursive_discover
from discovery.subdomain_discovery.subdomain_discovery import discover_subdomains, probe_candidates
from discovery.classification.classification import classify_host
from registry.registry import add_or_update_host, update_from_scan
from config.settings import Config
from bot.scan_cache import store_scan
from bot.handlers.scan_nav import exec_summary, scan_completion_summary, host_state_line
from notifications.centre import notify_host_registered, notify_discovery_completed
from bot.keyboards.scan_nav_kb import scan_result_menu
from bot.keyboards.user_kb import back_to_user_menu, scan_running_kb
from bot.ui import design
from bot.ui.formatting import esc, render, render_pages
from bot.ui.subdomain_view import subdomain_section
from bot.ui.replies import reply, denied, usage, done, failed
from scanner.port_scanner.port_scanner import scan_ports
from intelligence.url_intelligence.url_extractor import extract_urls
from intelligence.realtime import DATA_HISTORICAL, assess_freshness
from bot.handlers.scan_ref import new_scan_ref

logger = logging.getLogger(__name__)


def _job_id():
    return new_scan_ref()


async def scan_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    args = context.args
    text = update.message.text or ""
    targets = []
    if args:
        targets = args
    else:
        lines = text.split("\n")
        for ln in lines[1:]:
            ln = ln.strip()
            if ln:
                targets.append(ln)
    if not targets:
        await usage(update, "/scan <target>")
        return
    await scan_targets(update, context, targets)


async def scan_targets(update, context, targets):
    """Run a scan for one or more targets. Guarded by access, lockdown and rate limit."""
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    if not await rate_limit_check(tg_id, "scan"):
        await denied(update, "Rate limit exceeded. Try again later.", title="Rate Limit")
        return
    mode = context.user_data.get("scan_mode", "auto")
    cats = context.user_data.get("scan_cats", [])
    bulk = len(targets) > 1 or mode == "bulk"
    if bulk:
        await run_bulk_scan(update, context, targets, mode, cats)
    else:
        await run_single_scan(update, context, targets[0], mode, cats)


async def run_single_scan(update, context, target, mode, cats):
    tg_id = update.effective_user.id
    job_id = _job_id()
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": job_id,
        "user_telegram_id": tg_id,
        "scan_type": "HOST_SCAN",
        "target": target,
        "status": "RUNNING",
        "mode": mode,
        "options": ",".join(cats),
        "created_at": now_iso(),
        "started_at": now_iso(),
        "cancel_flag": 0,
        "cancelled_at": None,
        "cancelled_by": None,
        "cancel_reason": None,
    })
    state = {"percent": 0, "stage": "starting direct checks", "last": 0.0}

    def _progress_text():
        return "\n".join([
            design.category(design.GLYPH["scan"], "Latest Scanner Analysis"), "",
            design.field("Target", target),
            f"{design.progress_bar(state['percent'])}  {state['percent']}%",
            design.note(f"🔎 Current activity: {state['stage']}"),
        ])

    async def report(percent, stage):
        """Edit one message with real stage progress; never invent a stage."""
        state["percent"] = max(state["percent"], int(percent))
        state["stage"] = stage
        now = time.monotonic()
        if state["last"] and now - state["last"] < 1.2:
            return
        state["last"] = now
        try:
            await msg.edit_text(
                render(_progress_text()),
                parse_mode="HTML",
                reply_markup=scan_running_kb(job_id, "host"),
            )
        except Exception as e:
            logger.debug("progress update skipped: %s", e)

    msg = await update.message.reply_text(
        render(_progress_text()),
        parse_mode="HTML",
        reply_markup=scan_running_kb(job_id, "host"),
    )
    try:
        scan = await scan_host(target, job_id=job_id, progress=report)
        if scan.get("status") == "CANCELLED":
            await db.update(
                "scan_jobs",
                {"status": "CANCELLED", "finished_at": now_iso()},
                "job_id=?",
                (job_id,),
            )
            await msg.edit_text(
                render("\n".join([
                    design.category(design.GLYPH["cancel"], "Scan Cancelled"), "",
                    design.field("Scan ID", job_id),
                    design.note("The scan stopped and its reference is closed."),
                ])),
                parse_mode="HTML",
                reply_markup=back_to_user_menu(),
            )
            return
        report = format_host_report(scan)
        http = scan.get("http") or {}
        ipi = scan.get("ip_intel") or {}
        dns = scan.get("dns") or {}
        await db.insert("host_scan_results", {
            "job_id": job_id,
            "target": target,
            "dns_a": str(dns.get("A", {}).get("values")),
            "dns_aaaa": str(dns.get("AAAA", {}).get("values")),
            "dns_mx": str(dns.get("MX", {}).get("values")),
            "dns_ns": str(dns.get("NS", {}).get("values")),
            "dns_txt": str(dns.get("TXT", {}).get("values")),
            "dns_cname": str(dns.get("CNAME", {}).get("values")),
            "http_status": http.get("http_status"),
            "https_status": http.get("https_status"),
            "final_url": http.get("final_url"),
            "redirect_chain": str(http.get("redirect_chain")),
            "content_type": http.get("content_type"),
            "response_time_ms": http.get("response_time_ms"),
            "server_header": http.get("server_header"),
            "ip_address": scan.get("ip"),
            "country": ipi.get("country"),
            "isp": ipi.get("isp"),
            "asn": ipi.get("asn"),
            "org": ipi.get("org"),
            "hosting_provider": ipi.get("hosting"),
            "reverse_dns": ipi.get("reverse_dns"),
            "server_tech": str((scan.get("server_tech") or {}).get("technologies")),
            "os_indicator": scan.get("os_indicator"),
            "cdn_proxy": str((scan.get("cdn") or {}).get("provider")),
            "errors": str(scan.get("errors", []) + (http.get("errors") or [])),
            "scanned_at": now_iso(),
        })
        await db.update("scan_jobs", {"status": "COMPLETED", "finished_at": now_iso(), "result_summary": report[:500]}, "job_id=?", (job_id,))
        # Real-time registry update: any qualifying live observation, not only
        # HTTP 200.  A 403 or a DNS answer is still a real host.
        registry_note = ""
        try:
            number, is_new, reason = await update_from_scan(scan, source="host_scan")
            if number is not None:
                registry_note = (
                    f"\nRegistry: {'NEW' if is_new else 'UPDATED'} host #{number} ({reason})"
                )
            else:
                registry_note = f"\nRegistry: not registered ({reason})"
        except Exception as e:
            logger.error("registry update failed: %s", e)
        store_scan(job_id, "HOST_SCAN", scan, report, summary=exec_summary(scan), user_id=tg_id)
        try:
            import json as _json
            await db.update("scan_jobs", {"result_json": _json.dumps(scan)}, "job_id=?", (job_id,))
        except Exception as e:
            logger.error("result_json store failed: %s", e)
        # Progress message is closed, the report is sent as new messages.
        try:
            done = [
                design.category(design.GLYPH["done"], "Scan Complete"), "",
                design.field("Status", host_state_line(scan)),
            ]
            await msg.edit_text(render("\n".join(done)), parse_mode="HTML")
        except Exception as e:
            logger.error("progress message update failed: %s", e)
        try:
            await update.message.reply_text(scan_completion_summary(scan))
        except Exception as e:
            logger.error("completion summary send failed: %s", e)
        summary = exec_summary(scan)
        if registry_note:
            summary += f"\n{design.note(registry_note.strip())}"
        pages = render_pages(summary)
        for i, page in enumerate(pages):
            last = i == len(pages) - 1
            await update.message.reply_text(
                page,
                parse_mode="HTML",
                reply_markup=scan_result_menu(job_id) if last else None,
            )
    except Exception as e:
        logger.exception("scan failed")
        await db.update("scan_jobs", {"status": "FAILED", "finished_at": now_iso(), "error": str(e)}, "job_id=?", (job_id,))
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "Scan Failed"), "",
                design.field("Scan ID", job_id),
                design.warning(str(e)[:300]),
            ])),
            parse_mode="HTML",
        )


async def run_bulk_scan(update, context, targets, mode, cats):
    tg_id = update.effective_user.id
    await update.message.reply_text(
        render("\n".join([
            design.category("📦", "Bulk Scan"), "",
            design.field("Targets", len(targets)),
            design.note("Each target is scanned in turn."),
        ])),
        parse_mode="HTML",
    )
    for t in targets:
        await run_single_scan(update, context, t, mode, cats)
