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
    for index, target in enumerate(targets):
        result = await run_single_scan(update, context, target, mode, cats)
        # Cancelling the running scan stops the batch: starting the next
        # target after a cancel would scan a host the user just stopped.
        if isinstance(result, dict) and str(result.get("status") or "").upper() == "CANCELLED":
            remaining = len(targets) - index - 1
            if remaining:
                await update.message.reply_text(
                    render("\n".join([
                        design.category(design.GLYPH["cancel"], "Bulk Scan Stopped"), "",
                        design.field("Targets not scanned", remaining),
                        design.note("The cancelled scan stopped the whole batch."),
                    ])),
                    parse_mode="HTML", reply_markup=back_to_user_menu(),
                )
            break


# The command modules; imported so every existing import path keeps working.
from bot.handlers.scan_run import run_single_scan  # noqa: F401
from bot.handlers.scan_ops import sni_command  # noqa: F401
from bot.handlers.ws_ops import ws_command  # noqa: F401
from bot.handlers.discover_ops import discover_command  # noqa: F401
from bot.handlers.ports_ops import ports_command  # noqa: F401
from bot.handlers.basic_ops import (  # noqa: F401
    history_command, account_command, help_command, engines_command,
    benchmark_command,
)
from bot.handlers.user_ops import fetch_command, compare_command  # noqa: F401
from bot.handlers.admin_ops import (  # noqa: F401
    admin_command, approve_command, reject_command, block_command,
    suspend_command, restore_command,
)
from bot.handlers.system_ops import (  # noqa: F401
    backup_command, appoint_admin_command, remove_admin_command,
    lockdown_command, unlock_command, recover_command,
)

__all__ = [
    "scan_command", "scan_targets", "run_single_scan", "run_bulk_scan",
    "sni_command", "ws_command", "discover_command", "ports_command",
    "fetch_command", "history_command", "account_command", "help_command",
    "engines_command", "benchmark_command",
    "compare_command", "admin_command", "approve_command", "reject_command",
    "block_command", "suspend_command", "restore_command", "backup_command",
    "appoint_admin_command", "remove_admin_command", "lockdown_command",
    "unlock_command", "recover_command",
]
