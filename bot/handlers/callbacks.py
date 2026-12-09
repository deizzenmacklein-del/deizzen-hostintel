"""Callback query router."""
import logging
from telegram import Update
from telegram.ext import ContextTypes
from bot.middleware.auth_middleware import check_user_access
from security.auth import is_admin, has_permission
from security.lockdown import user_actions_allowed
from config.settings import Config
from bot.keyboards.user_kb import user_main_menu, back_to_user_menu, scan_mode_kb, custom_scan_categories_kb
from bot.keyboards.scan_nav_kb import scan_result_menu, section_nav
from bot.services.cancel_service import (
    ACTION_CANCEL_HOST,
    ACTION_CANCEL_PORT,
    can_cancel_scan,
    request_scan_cancel,
)
from bot.scan_cache import get_scan, load_scan
from bot.handlers.scan_nav import exec_summary, section_text
from bot.keyboards.admin_kb import admin_main_menu, back_to_admin_menu

logger = logging.getLogger(__name__)

# per-user custom scan selection state
custom_selections = {}


async def callback_router(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    await q.answer()
    data = q.data
    tg_id = q.from_user.id

    if data == "user:menu":
        if await is_admin(tg_id):
            await q.edit_message_text("Admin menu:", reply_markup=admin_main_menu())
        else:
            await q.edit_message_text("Main menu:", reply_markup=user_main_menu())
        return

    if data == "admin:menu":
        if not await is_admin(tg_id):
            await q.edit_message_text("Unauthorized.")
            return
        await q.edit_message_text("Admin menu:", reply_markup=admin_main_menu())
        return

    # User access check for user features
    if data.startswith("user:"):
        if not await user_actions_allowed(tg_id):
            await q.edit_message_text("System is in emergency lockdown.")
            return
        allowed, reason = await check_user_access(tg_id)
        if not allowed:
            await q.edit_message_text(f"Access not allowed: {reason}")
            return

    # Admin actions require admin
    if data.startswith("admin:"):
        if not await is_admin(tg_id):
            await q.edit_message_text("Unauthorized.")
            return
        perm_map = {
            "admin:users": "user_management",
            "admin:admins": "system_operations",
            "admin:security": "security_monitoring",
            "admin:backup": "system_operations",
            "admin:settings": "system_operations",
            "admin:scans": "scan_management",
            "admin:reports": "reports_analytics",
            "admin:audit": "security_monitoring",
            "admin:registry": "scan_management",
        }
        needed = None
        for prefix, perm in perm_map.items():
            if data == prefix or data.startswith(prefix + ":"):
                needed = perm
                break
        if needed and not await has_permission(tg_id, needed):
            await q.edit_message_text("Insufficient permissions.")
            return

    # Route
    if data == "user:host_scanner":
        await q.edit_message_text("Host Scanner - choose mode:", reply_markup=scan_mode_kb())
    elif data == "user:sni":
        await q.edit_message_text("SNI Analyzer.\nSend a hostname or hostname:ip to analyze.\nUse /sni <target>", reply_markup=back_to_user_menu())
    elif data == "user:ws":
        await q.edit_message_text("WebSocket Tester.\nSend /ws <endpoint>", reply_markup=back_to_user_menu())
    elif data == "user:discovery":
        await q.edit_message_text("Host Discovery.\nSend /discover <target>", reply_markup=back_to_user_menu())
    elif data == "user:history":
        await show_user_history(q, tg_id)
    elif data == "user:compare":
        await q.edit_message_text("Compare two scans.\nUsage: /compare <job_id_1> <job_id_2>\nFind job IDs in My Scan History.", reply_markup=back_to_user_menu())
    elif data == "user:reports":
        await q.edit_message_text("Reports are generated after scans. Use scan history to reopen.", reply_markup=back_to_user_menu())
    elif data == "user:account":
        await show_account(q, tg_id)
    elif data == "user:help":
        await show_help(q)
    elif data == "scan:auto":
        context.user_data["scan_mode"] = "auto"
        await q.edit_message_text("Send target (hostname/domain/URL/IP) for automatic scan.\nUse /scan <target>")
    elif data == "scan:custom":
        custom_selections.setdefault(tg_id, set())
        await q.edit_message_text("Select categories:", reply_markup=custom_scan_categories_kb(custom_selections[tg_id]))
    elif data.startswith("scan:cat:"):
        cat = data.split(":")[-1]
        s = custom_selections.setdefault(tg_id, set())
        if cat in s:
            s.discard(cat)
        else:
            s.add(cat)
        await q.edit_message_text("Select categories:", reply_markup=custom_scan_categories_kb(s))
    elif data == "scan:custom:run":
        context.user_data["scan_mode"] = "custom"
        context.user_data["scan_cats"] = list(custom_selections.get(tg_id, set()))
        await q.edit_message_text("Send target for custom scan.\nUse /scan <target>")
    elif data == "scan:bulk":
        context.user_data["scan_mode"] = "bulk"
        await q.edit_message_text("Send multiple targets separated by newlines.\nUse /scan with multiple lines.")
    elif data.startswith("scan_cancel:"):
        await handle_scan_cancel(q, tg_id, data)
    elif data.startswith("scanview:"):
        # parse: scanview:{job_id}:{section}[:page]
        parts = data.split(":")
        job_id = parts[1] if len(parts) > 1 else ""
        section = parts[2] if len(parts) > 2 else "menu"
        page = 1
        if len(parts) > 3:
            try:
                page = int(parts[3])
            except ValueError:
                page = 1
        cached = get_scan(job_id) or await load_scan(job_id)
        if not cached:
            await q.edit_message_text("Scan result not found or expired. Please rescan.", reply_markup=back_to_user_menu())
            return
        # authorization: owner isolation
        if cached.get("user_id") is not None and cached.get("user_id") != tg_id and not await is_admin(tg_id):
            await q.edit_message_text("Unauthorized: this scan belongs to another user.", reply_markup=back_to_user_menu())
            return
        scan = cached["result"]
        if cached.get("data_class") == "CACHED INTELLIGENCE":
            scan = {**scan, "view_data_class": "CACHED INTELLIGENCE"}
        from bot.handlers.scan_nav import section_pages, clamp_page, exec_summary
        from bot.keyboards.scan_nav_kb import section_nav
        if section == "menu":
            cancellable = cached.get("kind") in ("HOST_SCAN", "PORT_SCAN") and cached.get("result", {}).get("status") in ("RUNNING", "PENDING", "STARTED")
            await q.edit_message_text(exec_summary(scan), reply_markup=scan_result_menu(job_id, cached.get("kind"), cancellable=cancellable))
            return
        if section == "rescan":
            await q.edit_message_text(f"Rescan with /scan {scan.get('host')}", reply_markup=back_to_user_menu())
            return
        pages = section_pages(scan, section, cached)
        total = len(pages)
        page, total = clamp_page(page, total)
        txt = pages[page - 1] if pages else ""
        if not txt.strip():
            txt = "(no data)"
        await q.edit_message_text(txt[:4000], reply_markup=section_nav(job_id, section, page, total))

    # Admin
    elif data == "admin:overview":
        await admin_overview(q)
    elif data == "admin:users":
        await admin_users_list(q, tg_id)
    elif data == "admin:registry":
        await admin_registry_page(q, page=1)
    elif data.startswith("admin:registry:page:"):
        page = int(data.split(":")[-1])
        await admin_registry_page(q, page=page)
    elif data == "admin:scans":
        await admin_scans(q)
    elif data == "admin:security":
        await admin_security(q)
    elif data == "admin:admins":
        await admin_admins(q)
    elif data == "admin:reports":
        await admin_reports(q)
    elif data == "admin:audit":
        await admin_audit(q)
    elif data == "admin:backup":
        await admin_backup(q)
    elif data == "admin:settings":
        await admin_settings(q)
    elif data == "admin:providers":
        await admin_providers(q)
    else:
        await q.edit_message_text(f"Unknown action: {data}", reply_markup=back_to_user_menu())


async def handle_scan_cancel(q, tg_id, data):
    # parse: scan_cancel:{job_id}:{kind}
    parts = data.split(":")
    job_id = parts[1] if len(parts) > 1 else ""
    kind = parts[2] if len(parts) > 2 else ""
    action = {"host": ACTION_CANCEL_HOST, "port": ACTION_CANCEL_PORT}.get(kind)
    if not job_id or not action:
        await q.edit_message_text("Invalid cancel action.")
        return

    if not await user_actions_allowed(tg_id):
        await q.edit_message_text("System is in emergency lockdown.")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await q.edit_message_text(f"Access not allowed: {reason}")
        return

    outcome = await request_scan_cancel(job_id, tg_id, action)
    if not outcome["ok"]:
        if outcome["reason"] in ("scan already cancelled", "scan is already COMPLETED", "scan is already FAILED", "scan is already CANCELLED"):
            await q.edit_message_text(f"Scan already finalized: {outcome['reason']}")
        elif outcome["reason"] in ("not owner or admin", "no such scan"):
            await q.edit_message_text(f"Cannot cancel: {outcome['reason']}")
        else:
            await q.edit_message_text(f"Cannot cancel: {outcome['reason']}")
        return

    job = outcome["job"]
    status_line = (
        f"Scan {job['job_id']} cancelled by you.\n"
        f"Target: {job.get('target')}\n"
        f"Type: {job.get('scan_type')}\n"
        f"At: {outcome.get('now')}"
    )
    try:
        await q.edit_message_text(status_line, reply_markup=back_to_user_menu())
    except Exception as e:
        logger.exception("cancel message edit failed: %s", e)


async def show_user_history(q, tg_id):
    from database.db import get_db
    db = await get_db()
    rows = await db.fetchall("SELECT * FROM scan_jobs WHERE user_telegram_id=? ORDER BY id DESC LIMIT 20", (tg_id,))
    if not rows:
        await q.edit_message_text("No scan history yet.", reply_markup=back_to_user_menu())
        return
    lines = ["Your recent scans:"]
    for r in rows:
        lines.append(f"- {r['job_id']} | {r['scan_type']} | {r['target']} | {r['status']}")
    await q.edit_message_text("\n".join(lines), reply_markup=back_to_user_menu())


async def show_account(q, tg_id):
    from security.auth import get_user
    u = await get_user(tg_id)
    if not u:
        await q.edit_message_text("No account.", reply_markup=back_to_user_menu())
        return
    text = (
        f"Telegram ID: {u['telegram_id']}\n"
        f"Username: {u['username']}\n"
        f"State: {u['state']}\n"
        f"Registered: {u['created_at']}\n"
        f"Last activity: {u['last_activity']}\n"
    )
    await q.edit_message_text(text, reply_markup=back_to_user_menu())


async def show_help(q):
    text = (
        "Commands:\n"
        "/start - start bot\n"
        "/scan <target> - run scan\n"
        "/sni <target> - SNI analysis\n"
        "/ws <endpoint> - WebSocket test\n"
        "/discover <target> - host discovery\n"
        "/history - scan history\n"
        "/account - account info\n"
        "/help - this help\n"
    )
    await q.edit_message_text(text, reply_markup=back_to_user_menu())


# Admin helpers

async def admin_overview(q):
    from database.db import get_db
    db = await get_db()
    users = await db.fetchone("SELECT COUNT(*) c FROM users")
    approved = await db.fetchone("SELECT COUNT(*) c FROM users WHERE state='APPROVED'")
    pending = await db.fetchone("SELECT COUNT(*) c FROM users WHERE state='PENDING'")
    hosts = await db.fetchone("SELECT COUNT(*) c FROM registry_entries")
    scans = await db.fetchone("SELECT COUNT(*) c FROM scan_jobs")
    text = (
        "System Overview:\n"
        f"Total users: {users['c']}\n"
        f"Approved: {approved['c']}\n"
        f"Pending: {pending['c']}\n"
        f"Registry hosts: {hosts['c']}\n"
        f"Total scans: {scans['c']}\n"
    )
    await q.edit_message_text(text, reply_markup=back_to_admin_menu())


async def admin_users_list(q, tg_id):
    from database.db import get_db
    db = await get_db()
    rows = await db.fetchall("SELECT telegram_id, username, state, created_at FROM users ORDER BY id DESC LIMIT 30")
    if not rows:
        await q.edit_message_text("No users.", reply_markup=back_to_admin_menu())
        return
    lines = ["Users (latest 30):"]
    for r in rows:
        lines.append(f"{r['telegram_id']} @{r['username']} {r['state']} {r['created_at'][:10]}")
    await q.edit_message_text("\n".join(lines), reply_markup=back_to_admin_menu())


async def admin_registry_page(q, page=1):
    from registry.registry import get_registry_page
    rows, total = await get_registry_page(page=page, per_page=8)
    if not rows:
        await q.edit_message_text("Registry empty.", reply_markup=back_to_admin_menu())
        return
    lines = [f"Registry (page {page}, total {total}):"]
    for r in rows:
        lines.append(f"#{r['registry_number']} {r['host']} IP:{r['resolved_ip']} HTTP:{r['http_status']} SRV:{r['server_tech']}")
    # pagination buttons
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    btns = []
    if page > 1:
        btns.append(InlineKeyboardButton("Prev", callback_data=f"admin:registry:page:{page-1}"))
    if page * 8 < total:
        btns.append(InlineKeyboardButton("Next", callback_data=f"admin:registry:page:{page+1}"))
    kb = InlineKeyboardMarkup([btns] if btns else []) if btns else None
    if kb:
        await q.edit_message_text("\n".join(lines), reply_markup=kb)
    else:
        await q.edit_message_text("\n".join(lines), reply_markup=back_to_admin_menu())


async def admin_scans(q):
    from database.db import get_db
    db = await get_db()
    rows = await db.fetchall("SELECT job_id, user_telegram_id, scan_type, target, status, created_at FROM scan_jobs ORDER BY id DESC LIMIT 20")
    if not rows:
        await q.edit_message_text("No scans.", reply_markup=back_to_admin_menu())
        return
    lines = ["Recent scans:"]
    for r in rows:
        lines.append(f"{r['job_id']} u:{r['user_telegram_id']} {r['scan_type']} {r['target'][:40]} {r['status']}")
    await q.edit_message_text("\n".join(lines), reply_markup=back_to_admin_menu())


async def admin_security(q):
    from database.db import get_db
    db = await get_db()
    alerts = await db.fetchall("SELECT * FROM alerts ORDER BY id DESC LIMIT 20")
    if not alerts:
        await q.edit_message_text("No security alerts.", reply_markup=back_to_admin_menu())
        return
    lines = ["Recent alerts:"]
    for a in alerts:
        lines.append(f"[{a['severity']}] {a['title']} ({a['created_at'][:16]})")
    await q.edit_message_text("\n".join(lines), reply_markup=back_to_admin_menu())


async def admin_admins(q):
    from database.db import get_db
    db = await get_db()
    rows = await db.fetchall("SELECT telegram_id, is_primary_owner, permissions, active FROM administrators")
    lines = ["Administrators:"]
    for r in rows:
        lines.append(f"{r['telegram_id']} owner={r['is_primary_owner']} active={r['active']} perms={r['permissions']}")
    await q.edit_message_text("\n".join(lines), reply_markup=back_to_admin_menu())


async def admin_reports(q):
    await q.edit_message_text("Reports & Analytics - use System Overview for now.", reply_markup=back_to_admin_menu())


async def admin_audit(q):
    from security.audit import get_audit_logs
    rows = await get_audit_logs(limit=20)
    if not rows:
        await q.edit_message_text("No audit logs.", reply_markup=back_to_admin_menu())
        return
    lines = ["Audit logs (latest 20):"]
    for r in rows:
        lines.append(f"{r['timestamp'][:16]} {r['actor_telegram_id']} {r['action']} {r['target_id'] or ''}")
    await q.edit_message_text("\n".join(lines), reply_markup=back_to_admin_menu())


async def admin_backup(q):
    await q.edit_message_text("Backup: use /backup command (owner).", reply_markup=back_to_admin_menu())


async def admin_settings(q):
    from config.settings import Config
    s = Config.to_dict_safe()
    lines = ["System settings (safe):"]
    for k, v in s.items():
        lines.append(f"{k}={v}")
    await q.edit_message_text("\n".join(lines), reply_markup=back_to_admin_menu())


async def admin_providers(q):
    from intelligence.providers.provider_intel import key_status
    from intelligence.source_health.health import get_source_health
    ks = key_status()
    sh = get_source_health()
    lines = ["Provider Health (secrets hidden):"]
    for name, has_key in ks.items():
        status = sh.get(name, {}).get("status", "UNKNOWN") if isinstance(sh.get(name), dict) else sh.get(name, "UNKNOWN")
        lines.append(f"{name}: key={'SET' if has_key else 'MISSING'} status={status}")
    await q.edit_message_text("\n".join(lines), reply_markup=back_to_admin_menu())
