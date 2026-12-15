"""Callback query router."""
import logging
import re
from telegram import Update
from telegram.ext import ContextTypes
from security.auth import check_scan_access, is_admin, has_permission
from security.lockdown import user_actions_allowed
from config.settings import Config
from bot.keyboards.user_kb import (
    user_main_menu, full_user_menu, back_to_user_menu, scan_mode_kb, scan_input_kb,
    custom_scan_categories_kb,
)
from bot.ui import design, screens
from bot.ui.formatting import esc, render, render_pages
from bot.keyboards.scan_nav_kb import scan_result_menu, section_nav
from bot.services.cancel_service import (
    ACTION_CANCEL_DISCOVERY,
    ACTION_CANCEL_HOST,
    ACTION_CANCEL_PORT,
    can_cancel_scan,
    request_scan_cancel,
)
from bot.scan_cache import get_scan, load_scan
from bot.handlers.scan_nav import exec_summary, section_text
from bot.keyboards.admin_kb import admin_main_menu, admin_full_menu, back_to_admin_menu
from notifications.centre import CATEGORIES, add
from notifications.notification_queue import enqueue_notification

logger = logging.getLogger(__name__)

# per-user custom scan selection state
custom_selections = {}

TAG_RE = re.compile(r"<[^>]+>")
JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
ALLOWED_SCAN_SECTIONS = {
    "menu", "full", "rescan", "dns", "dnssec", "ip", "tech", "http", "tls",
    "security", "ports", "cdn", "perf", "related", "hotspot", "redirect",
}


def _valid_job_id(job_id):
    return bool(job_id) and bool(JOB_ID_RE.fullmatch(job_id))


def _deny(q, title, message):
    return page_message(
        q, title, [design.warning(message)],
        markup=back_to_user_menu(), emoji=design.GLYPH["denied"],
    )


async def replace_screen(q, text, markup=None):
    """Replace the message that owns the current screen.

    A callback from an older message or from a report must not rewrite that
    message: the new screen is sent at the current interaction point instead.
    This keeps old menus from moving the user backwards through the chat and
    keeps completed reports visible.
    """
    if screens.is_stale(q) or screens.keeps_report(q):
        await clear_keyboard(q)
        message = await say(q, text, markup)
        screens.remember(q, message, "screen")
        return message
    try:
        message = await q.edit_message_text(
            text, reply_markup=markup, parse_mode="HTML",
            disable_web_page_preview=True,
        )
        screens.remember(q, message or q.message, "screen")
        return message
    except Exception as e:
        if "not modified" in str(e).lower():
            screens.remember(q, q.message, "screen")
            return None
        await clear_keyboard(q)
        message = await say(q, text, markup)
        screens.remember(q, message, "screen")
        return message


async def clear_keyboard(q):
    """Drop the tapped keyboard before a report opens in a new message."""
    for target in (q, getattr(q, "message", None)):
        method = getattr(target, "edit_message_reply_markup", None)
        if method is None:
            continue
        try:
            await method(reply_markup=None)
            return
        except Exception:
            continue


async def replace_report(q, text, markup=None):
    """Replace a menu with the first page of a report, then append the rest."""
    pages = render_pages(text)
    message = await replace_screen(q, pages[0], markup if len(pages) == 1 else None)
    for index, page in enumerate(pages[1:], start=1):
        last = index == len(pages) - 1
        message = await q.message.reply_text(
            page, reply_markup=markup if last else None, parse_mode="HTML",
            disable_web_page_preview=True,
        )
    # The report owns the newest keyboard, but it is not a replaceable menu.
    screens.remember(q, message, "report")


async def say(q, text, markup=None):
    """Send a new message so earlier results stay in the chat."""
    try:
        message = await q.message.reply_text(
            text, reply_markup=markup, parse_mode="HTML", disable_web_page_preview=True,
        )
    except Exception as e:
        logger.error("html send failed, falling back to edit: %s", e)
        try:
            message = await q.edit_message_text(
                text, reply_markup=markup, parse_mode="HTML",
            )
        except Exception:
            logger.error("edit failed, falling back to plain text: %s", e)
            message = await q.message.reply_text(TAG_RE.sub("", text), reply_markup=markup)
    if markup is not None:
        screens.remember(q, message, "screen")
    return message


async def say_report(q, text, markup=None):
    """Send a plain report rendered with the shared typography, paginated."""
    pages = render_pages(text)
    msg = None
    for i, page in enumerate(pages):
        last = i == len(pages) - 1
        msg = await q.message.reply_text(
            page,
            reply_markup=markup if last else None,
            parse_mode="HTML",
            disable_web_page_preview=True,
        )
    if msg is not None:
        screens.remember(q, msg, "report")
    return msg


async def page_message(q, title, lines=None, markup=None, emoji=None):
    """A short consistent page inside the shared visual system."""
    body = [design.category(emoji or "◆", title)]
    if lines:
        body += ["", *lines]
    await say(q, render("\n".join(body)), markup=markup)


async def show_panel(q, context, admin, panel="user"):
    """Show the User Panel or the Admin Panel in the tapped screen.

    The two panels are separate destinations.  An administrator can use both,
    but the User Panel never displays administrator controls and the Admin
    Panel is only reachable after the server-side administrator check.
    """
    from bot.handlers.start import panel_text
    if panel == "admin" and not admin:
        await _admin_only(q)
        return
    title = panel_text(
        admin and panel == "admin",
        admin_username=getattr(q, "from_user", None) and q.from_user.username,
    )
    markup = admin_main_menu() if panel == "admin" else user_main_menu()
    await replace_screen(q, title, markup=markup)


async def _admin_only(q):
    """The one response for an administrator-only screen."""
    await page_message(
        q, "Administrator Only",
        [design.warning("🔒 This section is available to administrators only.")],
        markup=back_to_user_menu(), emoji=design.GLYPH["denied"],
    )


async def show_full_menu(q, context, tg_id):
    admin = await is_admin(tg_id)
    lines = [
        "📂 DEIZZEN HOSTINTEL · MENU",
        design.RULE,
        design.display("FULL USER MENU"),
        "",
        design.note("All tools, history and account pages."),
    ]
    if admin:
        lines.append(design.note("Administrative sections are included for this account."))
    await replace_screen(
        q, render("\n".join(lines)),
        markup=admin_full_menu() if admin else full_user_menu(),
    )


async def send_export(q, tg_id, job_id, fmt):
    """Send a stored report as a file, only after the user asks for it."""
    from bot.scan_cache import load_scan
    from bot.handlers.scan_nav import section_pages
    from reports.reports import text_to_pdf, txt_bytes

    if not _valid_job_id(job_id):
        await page_message(
            q, "Report Not Found",
            [design.warning("Run the scan again to create this report.")],
            emoji=design.GLYPH["bad"],
        )
        return
    cached = await load_scan(job_id)
    if not cached or not isinstance(cached.get("result"), dict):
        await page_message(
            q, "Report Not Found",
            [design.warning("Run the scan again to create this report.")],
            emoji=design.GLYPH["bad"],
        )
        return
    owner = cached.get("user_id")
    if owner is None:
        if not await is_admin(tg_id):
            await page_message(
                q, "Report Not Available",
                [design.warning("This report belongs to another user.")],
                emoji=design.GLYPH["denied"],
            )
            return
    elif owner != tg_id and not await is_admin(tg_id):
        await page_message(
            q, "Report Not Available",
            [design.warning("This report belongs to another user.")],
            emoji=design.GLYPH["denied"],
        )
        return
    scan_result = cached["result"]
    if job_id and not scan_result.get("job_id"):
        scan_result = {**scan_result, "job_id": job_id}
    if cached.get("kind") == "DISCOVERY":
        from bot.ui.discovery_view import full_report
        text = full_report(scan_result)
    else:
        text = "\n".join(section_pages(scan_result, "full", cached))
    if fmt == "pdf":
        doc = None
        if cached.get("kind") == "HOST_SCAN":
            try:
                from reports.pdf_report import host_scan_pdf
                doc = host_scan_pdf(scan_result, job_id=job_id)
            except Exception as e:
                logger.error("host pdf build failed: %s", e)
        if doc is None and cached.get("kind") == "DISCOVERY":
            try:
                from reports.pdf_report import discovery_pdf
                doc = discovery_pdf(scan_result, text)
            except Exception as e:
                logger.error("discovery pdf build failed: %s", e)
        if doc is None:
            doc = text_to_pdf(f"DEIZZEN HOSTINTEL - {job_id}", text)
    else:
        doc = txt_bytes(text)
    await q.message.reply_document(document=doc, filename=f"{job_id}.{fmt}")


async def show_scan_state(q, tg_id, job_id):
    """Explain a scan that has no stored report yet, instead of "expired".

    A running scan is still alive even though its result_json is written only
    when it finishes.  A failed or interrupted job must say so rather than
    pretending its report expired.
    """
    from database.db import get_db
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup

    db = await get_db()
    row = await db.fetchone(
        "SELECT job_id, user_telegram_id, scan_type, target, status, error "
        "FROM scan_jobs WHERE job_id=?",
        (job_id,),
    )
    if not row:
        await page_message(
            q, "Scan Not Found",
            [design.warning("The result expired or does not exist. Run the scan again.")],
            markup=back_to_user_menu(), emoji=design.GLYPH["bad"],
        )
        return
    owner = row.get("user_telegram_id")
    if owner is not None and owner != tg_id and not await is_admin(tg_id):
        await page_message(
            q, "Unauthorized",
            [design.warning("This scan belongs to another user.")],
            markup=back_to_user_menu(), emoji=design.GLYPH["denied"],
        )
        return
    status = str(row.get("status") or "").upper()
    kind = str(row.get("scan_type") or "").upper()
    lines = [
        design.field("Target", row.get("target")),
        design.field("Scan reference", job_id),
        design.field("Scan type", kind),
        design.status_field("Status", status),
    ]
    rows = []
    if status in ("RUNNING", "PENDING", "STARTED"):
        title, emoji = "Scan In Progress", design.GLYPH["scan"]
        lines.append(design.note(
            "The scan is still running in the background. Its live progress "
            "message stays active in this chat."
        ))
        cancel_kind = {"HOST_SCAN": "host", "PORT_SCAN": "port"}.get(kind)
        if cancel_kind:
            rows.append([InlineKeyboardButton(
                "❌ Cancel Scan",
                callback_data=f"scan_cancel:{job_id}:{cancel_kind}",
            )])
    elif status in ("FAILED", "ERROR"):
        title, emoji = "Scan Failed", design.GLYPH["bad"]
        if row.get("error"):
            lines.append(design.warning(str(row.get("error"))[:300]))
        lines.append(design.note("No report was stored for this scan."))
    elif status == "CANCELLED":
        title, emoji = "Scan Cancelled", design.GLYPH["cancel"]
        lines.append(design.note("The scan stopped and no report was stored."))
    elif status == "INTERRUPTED":
        title, emoji = "Scan Interrupted", design.GLYPH["warning"]
        lines.append(design.note(
            "The service restarted before this scan finished, so no report "
            "was stored. Run the scan again to collect fresh evidence."
        ))
    else:
        title, emoji = "Report Data Unavailable", design.GLYPH["warning"]
        lines.append(design.note(
            "This scan finished, but no stored report data is available."
        ))
    rows.extend(back_to_user_menu().inline_keyboard)
    await replace_screen(
        q, render("\n".join([design.category(emoji, title), "", *lines])),
        markup=InlineKeyboardMarkup(rows),
    )


async def callback_router(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    try:
        await q.answer()
    except Exception as e:
        logger.warning("callback answer failed: %s", e)
    data = q.data
    tg_id = q.from_user.id
    if context is not None and getattr(context, "user_data", None) is not None:
        state = context.user_data
        if data != "user:discovery" and not str(data or "").startswith("dscan:"):
            state.pop("discovery_mode", None)
        # A scan mode is only armed while the scan flow is active.  Leaving
        # Host Scanner must not turn the next unrelated chat message into a
        # scan target.
        if not str(data or "").startswith("scan:"):
            state.pop("scan_mode", None)
            state.pop("scan_cats", None)
        if not str(data or "").startswith("image:"):
            state.pop("image_mode", None)
    logger.info(
        "callback: data=%s tg_id=%s chat=%s",
        data, tg_id, getattr(getattr(q, "message", None), "chat_id", None),
    )

    # Report files are sent only on request (PDF / TXT buttons after a scan).
    if data.startswith("export:"):
        if not await user_actions_allowed(tg_id):
            await page_message(
                q, "Emergency Lockdown",
                [design.warning("User actions are paused during lockdown.")],
                emoji=design.GLYPH["security"],
            )
            return
        allowed, reason = await check_scan_access(tg_id)
        if not allowed:
            await _deny(q, "Access Denied", f"Access not allowed: {reason}")
            return
        parts = data.split(":")
        job_id = parts[1] if len(parts) > 1 else ""
        fmt = parts[2] if len(parts) > 2 else "txt"
        if fmt not in ("pdf", "txt"):
            fmt = "txt"
        if not _valid_job_id(job_id):
            await _deny(q, "Invalid Request", "The report reference is invalid.")
            return
        await send_export(q, tg_id, job_id, fmt)
        return

    # Access request flow for not-yet-approved users.
    if data == "access:request":
        from security.auth import get_user, create_user
        user = q.from_user
        existing = await get_user(tg_id)
        newly_created = existing is None
        if existing is None:
            await create_user(tg_id, username=user.username, display_name=user.full_name)
            existing = await get_user(tg_id)
            try:
                from bot.handlers.start import notify_admins_new_registration
                await notify_admins_new_registration(context, tg_id, user.username, user.full_name)
            except Exception as e:
                logger.error("notify admins failed: %s", e)
        state = (existing or {}).get("state", "PENDING")
        if state == "APPROVED":
            await page_message(
                q, "Access Status",
                [design.note("Your access is already approved. Use the dashboard to continue.")],
                emoji=design.GLYPH["ok"],
            )
            return
        if state in ("REJECTED", "SUSPENDED", "BLOCKED", "REVOKED"):
            await page_message(
                q, "Access Restricted",
                [design.warning("Your access has been restricted. Contact the administrator.")],
                emoji=design.GLYPH["denied"],
            )
            return
        if state == "PENDING" and not newly_created:
            await page_message(
                q, "Access Request",
                [design.note("Your request is already pending review. You will be notified when it is approved.")],
                emoji=design.GLYPH["partial"],
            )
            return
        await page_message(
            q, "Access Request",
            [
                "💙 Your access request has been received!",
                "",
                "Our administrator will review your request shortly.",
                "",
                "⏳ Thank you for your patience. You'll be notified when access is approved.",
            ],
            emoji="💙",
        )
        from security.audit import log_audit
        await log_audit(tg_id, "access_requested", "user", tg_id)
        return

    # Dashboards are reused, so repeated taps do not pile up duplicate panels.
    if data in ("user:menu", "admin:menu"):
        admin = await is_admin(tg_id)
        if data == "admin:menu" and not admin:
            await _admin_only(q)
            return
        # Show the panel that was actually selected.  An administrator keeps
        # both panels, but User Panel is the user dashboard, not the control
        # panel.
        await show_panel(
            q, context, admin, panel="admin" if data == "admin:menu" else "user",
        )
        return

    # Full menu: admins also get the admin sections here.
    if data in ("user:usermenu", "admin:full"):
        await show_full_menu(q, context, tg_id)
        return

    # Scan callbacks are protected even when invoked directly.
    if data.startswith("scan:"):
        if not await user_actions_allowed(tg_id):
            await page_message(
                q, "Emergency Lockdown",
                [design.warning("User actions are paused during lockdown.")],
                emoji=design.GLYPH["security"],
            )
            return
        # Primary owner and active administrators keep scan access without a
        # user row. Ordinary users must be APPROVED, and a restricted account
        # never passes, even when its administrator record is still active.
        allowed, reason = await check_scan_access(tg_id)
        if not allowed:
            await page_message(
                q, "Access Denied",
                [design.warning(f"Access not allowed: {reason}")],
                emoji=design.GLYPH["denied"],
            )
            return

    # User access check for user features.  The dashboard shows the User Panel
    # to administrators too, so the same scan access rule applies here.
    if data.startswith("user:"):
        if not await user_actions_allowed(tg_id):
            await page_message(
                q, "Emergency Lockdown",
                [design.warning("User actions are paused during lockdown.")],
                emoji=design.GLYPH["security"],
            )
            return
        allowed, reason = await check_scan_access(tg_id)
        if not allowed:
            await page_message(
                q, "Access Denied",
                [design.warning(f"Access not allowed: {reason}")],
                emoji=design.GLYPH["denied"],
            )
            return

    # Admin actions require admin
    if data.startswith("admin:"):
        if not await is_admin(tg_id):
            await _admin_only(q)
            return
        perm_map = {
            "admin:users": "user_management",
            "admin:approve": "user_management",
            "admin:reject": "user_management",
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
            await page_message(
                q, "Insufficient Permissions",
                [design.warning("This account lacks the required permission.")],
                emoji=design.GLYPH["denied"],
            )
            return

    # Standalone Subdomain Discovery is domain-first: the button asks for a
    # domain and the next typed message starts the session, with no command.
    if data == "user:discovery":
        from bot.handlers.discover_ops import discovery_start_text, discovery_start_markup
        context.user_data["discovery_mode"] = True
        await replace_screen(
            q, discovery_start_text(), markup=discovery_start_markup(),
        )
        return

    if data.startswith("dscan:"):
        if not await user_actions_allowed(tg_id):
            await page_message(
                q, "Emergency Lockdown",
                [design.warning("User actions are paused during lockdown.")],
                emoji=design.GLYPH["security"],
            )
            return
        allowed, reason = await check_scan_access(tg_id)
        if not allowed:
            await _deny(q, "Access Denied", f"Access not allowed: {reason}")
            return
        from bot.handlers.discover_ops import handle_discovery_callback
        await handle_discovery_callback(q, context, tg_id, data)
        return

    if data.startswith("image:"):
        if not await user_actions_allowed(tg_id):
            await page_message(
                q, "Emergency Lockdown",
                [design.warning("User actions are paused during lockdown.")],
                emoji=design.GLYPH["security"],
            )
            return
        allowed, reason = await check_scan_access(tg_id)
        if not allowed:
            await _deny(q, "Access Denied", f"Access not allowed: {reason}")
            return
        from bot.handlers.image_ops import handle_image_callback
        await handle_image_callback(q, context, tg_id, data)
        return

    # Route
    if data == "user:host_scanner":
        lines = [
            design.category(design.GLYPH["scan"], "Host Scanner"), "",
            design.note("Choose a scan mode, then send the target."),
            design.note("🔎 Domain, hostname, URL or IP address."),
        ]
        await replace_screen(q, render("\n".join(lines)), markup=scan_mode_kb())
    elif data == "user:sni":
        lines = [
            design.category(design.GLYPH["tls"], "TLS & SNI"), "",
            design.note("Host Scanner reports TLS, SNI, certificate and cipher evidence."),
            design.note("The dedicated SNI analyzer is still available with /sni."),
        ]
        await replace_screen(q, render("\n".join(lines)), markup=back_to_user_menu())
    elif data == "user:ws":
        lines = [
            design.category("🌐", "WebSocket Tester"), "",
            design.field("Endpoint", "wss://host/path"),
            "",
            design.note("Send /ws <endpoint> to test the upgrade and TLS handshake."),
        ]
        await replace_screen(q, render("\n".join(lines)), markup=back_to_user_menu())
    elif data == "user:history" or data.startswith("user:history:page:"):
        page = data.rsplit(":", 1)[-1] if data.startswith("user:history:page:") else "1"
        try:
            page_number = max(1, int(page))
        except (TypeError, ValueError):
            page_number = 1
        await show_user_history(q, tg_id, page_number)
    elif data == "user:compare":
        lines = [
            design.category("⚖️", "Compare Scans"), "",
            design.field("Usage", "/compare SCAN-xxxx SCAN-yyyy"),
            "",
            design.note("Find scan IDs in My Scan History."),
        ]
        await replace_screen(q, render("\n".join(lines)), markup=back_to_user_menu())
    elif data == "user:reports" or data.startswith("user:reports:page:"):
        page = data.rsplit(":", 1)[-1] if data.startswith("user:reports:page:") else "1"
        try:
            page_number = max(1, int(page))
        except (TypeError, ValueError):
            page_number = 1
        await show_user_reports(q, tg_id, page_number)
    elif data == "user:image":
        from bot.handlers.image_ops import show_image_menu
        await show_image_menu(q, context, tg_id)
    elif data == "user:account":
        await show_account(q, tg_id)
    elif data == "user:help":
        await show_help(q)
    elif data == "scan:auto":
        context.user_data["scan_mode"] = "auto"
        lines = [
            design.category(design.GLYPH["scan"], "Automatic Scan"), "",
            design.note("Send the domain, hostname, URL or IP address to scan."),
            design.note("💡 Example: example.org"),
        ]
        await replace_screen(q, render("\n".join(lines)), markup=scan_input_kb())
    elif data == "scan:custom":
        custom_selections.setdefault(tg_id, set())
        lines = [
            design.category("🎛️", "Custom Scan"), "",
            design.note("Select the scan categories to include."),
        ]
        await replace_screen(
            q, render("\n".join(lines)),
            markup=custom_scan_categories_kb(custom_selections[tg_id]),
        )
    elif data.startswith("scan:cat:"):
        cat = data.split(":")[-1]
        s = custom_selections.setdefault(tg_id, set())
        if cat in s:
            s.discard(cat)
        else:
            s.add(cat)
        lines = [
            design.category("🎛️", "Custom Scan"), "",
            design.note("Select the scan categories to include."),
        ]
        await replace_screen(q, render("\n".join(lines)), markup=custom_scan_categories_kb(s))
    elif data == "scan:custom:run":
        context.user_data["scan_mode"] = "custom"
        context.user_data["scan_cats"] = list(custom_selections.get(tg_id, set()))
        lines = [
            design.category("🎛️", "Custom Scan"), "",
            design.note("Send the domain, hostname, URL or IP address to scan."),
            design.note("💡 Example: example.org"),
        ]
        await replace_screen(q, render("\n".join(lines)), markup=scan_input_kb())
    elif data == "scan:bulk":
        context.user_data["scan_mode"] = "bulk"
        lines = [
            design.category("📦", "Bulk Scan"), "",
            design.field("Format", "one host per line"),
            design.note("Example: example.com then example.org on the next line."),
        ]
        await replace_screen(q, render("\n".join(lines)), markup=scan_input_kb())
    elif data.startswith("scan_cancel:"):
        await handle_scan_cancel(q, tg_id, data)
    elif data.startswith("scanview:"):
        # Independent authorization: hidden buttons and prior navigation are not trusted.
        if not await user_actions_allowed(tg_id):
            await page_message(
                q, "Emergency Lockdown",
                [design.warning("User actions are paused during lockdown.")],
                emoji=design.GLYPH["security"],
            )
            return
        allowed, reason = await check_scan_access(tg_id)
        if not allowed:
            await _deny(q, "Access Denied", f"Access not allowed: {reason}")
            return
        # parse: scanview:{job_id}:{section}[:page]
        parts = data.split(":")
        job_id = parts[1] if len(parts) > 1 else ""
        section = parts[2] if len(parts) > 2 else "menu"
        page = 1
        if len(parts) > 3:
            try:
                page = int(parts[3])
            except (TypeError, ValueError):
                page = 1
        if not _valid_job_id(job_id):
            await _deny(q, "Invalid Request", "The scan reference is invalid.")
            return
        if section not in ALLOWED_SCAN_SECTIONS:
            await _deny(q, "Invalid Section", "That report section is not available.")
            return
        cached = get_scan(job_id) or await load_scan(job_id)
        if not cached or not isinstance(cached.get("result"), dict):
            await show_scan_state(q, tg_id, job_id)
            return
        # authorization: owner isolation; unknown owner is not public.
        owner = cached.get("user_id")
        if owner is None:
            if not await is_admin(tg_id):
                await page_message(
                    q, "Unauthorized",
                    [design.warning("This scan belongs to another user.")],
                    markup=back_to_user_menu(), emoji=design.GLYPH["denied"],
                )
                return
        elif owner != tg_id and not await is_admin(tg_id):
            await page_message(
                q, "Unauthorized",
                [design.warning("This scan belongs to another user.")],
                markup=back_to_user_menu(), emoji=design.GLYPH["denied"],
            )
            return
        scan = cached["result"]
        if cached.get("job_id") and not scan.get("job_id"):
            scan = {**scan, "job_id": cached["job_id"]}
        if cached.get("data_class") == "CACHED INTELLIGENCE":
            scan = {**scan, "view_data_class": "CACHED INTELLIGENCE"}
        # A scan launched from a Discovery candidate keeps its parent workflow.
        # Every screen it produces returns there, never to Host Scanner's
        # Automatic/Custom menu.
        discovery = scan.get("discovery_origin") or None
        from bot.handlers.scan_nav import (
            section_pages, clamp_page, exec_summary, host_is_dead, DEAD_HOST_MESSAGE,
        )
        from bot.keyboards.scan_nav_kb import section_nav
        from telegram import InlineKeyboardMarkup
        dead_host = (
            cached.get("kind") == "HOST_SCAN" and not discovery
            and host_is_dead(scan)
        )
        if dead_host and section not in ("menu", "full"):
            # A stale button from a dead-host report must not open an
            # investigation that needs a reachable service.
            await page_message(
                q, "Host Not Reachable",
                [design.warning(DEAD_HOST_MESSAGE)],
                markup=InlineKeyboardMarkup([
                    [InlineKeyboardButton(
                        "🔎 Subdomain Discovery", callback_data="user:discovery",
                    )],
                    [InlineKeyboardButton(
                        "🏠 Back to Main Dashboard", callback_data="user:menu",
                    )],
                ]),
                emoji=design.GLYPH["bad"],
            )
            return
        if section == "menu":
            cancellable = cached.get("kind") in ("HOST_SCAN", "PORT_SCAN") and cached.get("result", {}).get("status") in ("RUNNING", "PENDING", "STARTED")
            await replace_report(
                q, exec_summary(scan),
                markup=scan_result_menu(
                    job_id, cached.get("kind"), cancellable=cancellable,
                    discovery=discovery, provider=bool(scan.get("provider_intel")),
                    dead=dead_host,
                ),
            )
            return
        if section == "rescan":
            target = scan.get("target") or scan.get("host")
            if not target:
                await page_message(
                    q, "Rescan Unavailable",
                    [design.warning("This scan has no stored target.")],
                    markup=back_to_user_menu(), emoji=design.GLYPH["warning"],
                )
                return
            # Drop the old menu before a second scan starts, so a double tap
            # cannot launch two scans against the same target.
            await clear_keyboard(q)
            from bot.handlers.scan_run import run_single_scan
            await run_single_scan(
                type("RescanUpdate", (), {
                    "effective_user": q.from_user,
                    "effective_message": q.message,
                })(),
                context, str(target), "auto", [], discovery_origin=discovery,
            )
            return
        if section == "full" and discovery:
            # The handoff report has no section navigation, so the complete
            # report is delivered as consecutive pages instead of hiding all
            # but the first behind a pagination control that is not offered.
            await replace_report(
                q, "\n".join(section_pages(scan, "full", cached)),
                markup=scan_result_menu(
                    job_id, cached.get("kind"), discovery=discovery,
                ),
            )
            return
        pages = section_pages(scan, section, cached)
        total = len(pages)
        page, total = clamp_page(page, total)
        txt = pages[page - 1] if pages else ""
        if not txt.strip():
            txt = "No data was recorded for this section."
        await clear_keyboard(q)
        chunks = render_pages(txt, page_size=2600)
        message = None
        for index, chunk in enumerate(chunks):
            last = index == len(chunks) - 1
            message = await q.message.reply_text(
                chunk,
                reply_markup=section_nav(
                    job_id, section, page, total, discovery=discovery,
                ) if last else None,
                parse_mode="HTML",
                disable_web_page_preview=True,
            )
        if message is not None:
            screens.remember(q, message, "report")

    # Admin
    elif data == "admin:overview":
        await admin_overview(q)
    elif data == "admin:users":
        await admin_users_list(q, tg_id)
    elif data.startswith("admin:approve:"):
        parts = data.split(":")
        try:
            target = int(parts[2]) if len(parts) > 2 else None
        except ValueError:
            target = None
        if target is None:
            await page_message(q, "Invalid Request", [design.warning("Missing user ID.")], emoji=design.GLYPH["denied"])
            return
        # Permission already checked above (is_admin + user_management).
        from security.auth import set_user_state, get_user_state
        # 1. Only act on a still-PENDING request. Re-tapping a stale button
        #    after a decision (or a double-tap / race) must not re-apply.
        before = await get_user_state(target)
        if before is None:
            await page_message(q, "User Not Found", [design.warning("No account with that Telegram ID.")], emoji=design.GLYPH["denied"])
            return
        if before != "PENDING":
            await page_message(q, "Already Decided", [design.note("This request is no longer pending."), design.field("Telegram ID", target), design.field("Current state", before)], emoji=design.GLYPH["partial"])
            await admin_users_list(q, tg_id)
            return
        # 2. Persist the decision first (this also writes the audit row).
        await set_user_state(target, "APPROVED", actor_id=tg_id, reason="approved by admin from dashboard")
        # 3. Verify the saved state before telling anyone the outcome.
        saved = await get_user_state(target)
        if saved != "APPROVED":
            logger.error("approve: saved state %s != APPROVED for %s", saved, target)
        # 4. Store the decision in the Notifications Centre (history preserved).
        try:
            await add(target, "USER_REQUESTS", "request_answered", subject="Registration approved", detail="Your access is now approved. Use /start to open the dashboard.", dedupe_key=f"approval:{target}:APPROVED")
        except Exception as e:
            logger.error("approve: store notification failed: %s", e)
        try:
            await enqueue_notification(target, "APPROVAL", {"text": "Your registration has been approved. Use /start to access the dashboard.", "target": str(target)}, notification_id=f"approval:{target}:APPROVED")
        except Exception as e:
            logger.warning("approve: enqueue failed for %s: %s", target, e)
        await page_message(q, "User Approved", [design.field("Telegram ID", target)])
        await admin_users_list(q, tg_id)
        return
    elif data.startswith("admin:reject:"):
        parts = data.split(":")
        try:
            target = int(parts[2]) if len(parts) > 2 else None
        except ValueError:
            target = None
        reason = ":".join(parts[3:]) if len(parts) > 3 else "rejected from dashboard"
        if target is None:
            await page_message(q, "Invalid Request", [design.warning("Missing user ID.")], emoji=design.GLYPH["denied"])
            return
        from security.auth import set_user_state, get_user_state
        before = await get_user_state(target)
        if before is None:
            await page_message(q, "User Not Found", [design.warning("No account with that Telegram ID.")], emoji=design.GLYPH["denied"])
            return
        if before != "PENDING":
            await page_message(q, "Already Decided", [design.note("This request is no longer pending."), design.field("Telegram ID", target), design.field("Current state", before)], emoji=design.GLYPH["partial"])
            await admin_users_list(q, tg_id)
            return
        await set_user_state(target, "REJECTED", actor_id=tg_id, reason=reason)
        saved = await get_user_state(target)
        if saved != "REJECTED":
            logger.error("reject: saved state %s != REJECTED for %s", saved, target)
        try:
            await add(target, "USER_REQUESTS", "request_answered", subject="Registration rejected", detail=reason, dedupe_key=f"approval:{target}:REJECTED")
        except Exception as e:
            logger.error("reject: store notification failed: %s", e)
        try:
            await enqueue_notification(target, "REJECTION", {"text": f"Your registration was rejected. {reason}.", "target": str(target)}, notification_id=f"approval:{target}:REJECTED")
        except Exception as e:
            logger.warning("reject: enqueue failed for %s: %s", target, e)
        await page_message(q, "User Rejected", [design.field("Telegram ID", target), design.field("Reason", reason)])
        await admin_users_list(q, tg_id)
        return
    elif data == "admin:registry":
        await admin_registry_page(q, page=1)
    elif data.startswith("admin:registry:page:"):
        try:
            page = int(data.split(":")[-1])
        except (TypeError, ValueError):
            page = 1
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
    elif data == "notif:MENU":
        from notifications.centre import list_for, unread_counts, total_unread
        unread = await unread_counts(tg_id)
        all_notifs = await list_for(tg_id)
        grouped = {cat: [] for cat in ("REGISTERED_HOSTS", "USER_REQUESTS", "DISCOVERY_UPDATES", "SYSTEM")}
        for n in all_notifs:
            cat = n["category"]
            if cat in grouped:
                grouped[cat].append(n)
        lines = []
        cat_order = ("REGISTERED_HOSTS", "USER_REQUESTS", "DISCOVERY_UPDATES", "SYSTEM")
        for cat in cat_order:
            title_glyph, title_name = CATEGORIES[cat]
            cat_notifs = grouped.get(cat, [])
            if not cat_notifs:
                lines.append(design.note(f"{title_glyph} {title_name} — no events"))
                continue
            lines.append(design.category(title_glyph, title_name))
            for n in cat_notifs[:8]:
                event = n.get("event", "")
                subject = n.get("subject", "")
                detail = n.get("detail", "")
                created = str(n.get("created_at", ""))[:12]
                lines.append(design.bullet(f"🗂️ {subject} — {created}"))
                if detail:
                    lines[-1] += f": {detail}"
            if len(cat_notifs) > 8:
                lines.append(design.note(f"…and {len(cat_notifs) - 8} more"))
            lines.append("")
        total_unread = await total_unread(tg_id)
        lines.append(design.category("⚙️", f"Total unread: {total_unread}"))
        lines.append(design.note("Select a category for details."))
        await say(q, render("\n".join(lines)), markup=back_to_user_menu())
    else:
        await page_message(
            q, "Unknown Action",
            [design.warning(f"Action not recognised: {data}")],
            markup=back_to_user_menu(), emoji=design.GLYPH["warning"],
        )


async def handle_scan_cancel(q, tg_id, data):
    # parse: scan_cancel:{job_id}:{kind}
    parts = data.split(":")
    job_id = parts[1] if len(parts) > 1 else ""
    kind = parts[2] if len(parts) > 2 else ""
    action = {
        "host": ACTION_CANCEL_HOST,
        "port": ACTION_CANCEL_PORT,
        "discovery": ACTION_CANCEL_DISCOVERY,
    }.get(kind)
    if not _valid_job_id(job_id) or not action:
        await page_message(
            q, "Invalid Cancel Request",
            [design.warning("The scan reference is missing or invalid.")],
            emoji=design.GLYPH["warning"],
        )
        return

    if not await user_actions_allowed(tg_id):
        await page_message(
            q, "Emergency Lockdown",
            [design.warning("User actions are paused during lockdown.")],
            emoji=design.GLYPH["security"],
        )
        return
    # Same rule as the scan callbacks: an active administrator can stop a job
    # without a users row; a restricted account never can.
    allowed, reason = await check_scan_access(tg_id)
    if not allowed:
        await page_message(
            q, "Access Denied",
            [design.warning(f"Access not allowed: {reason}")],
            emoji=design.GLYPH["denied"],
        )
        return

    outcome = await request_scan_cancel(job_id, tg_id, action)
    job = outcome.get("job") or {}
    if kind == "discovery":
        # Discovery owns one clean cancellation screen: no report, no DNS
        # intelligence, and an immediate way to enter another domain.  A
        # repeated cancel edits that same screen instead of adding a second
        # cancellation message.
        from bot.handlers.discover_ops import (
            discovery_cancelled_markup, discovery_cancelled_text,
        )
        already_stopping = (
            str(job.get("status") or "").upper() == "CANCELLED"
            or bool(job.get("cancel_flag"))
        )
        if not outcome["ok"] and not already_stopping:
            await page_message(
                q, "Cannot Cancel",
                [design.warning(str(outcome["reason"])), design.note(f"Scan ID {job_id}.")],
                emoji=design.GLYPH["warning"],
            )
            return
        # The cancel button lives on the discovery progress message.  Replace
        # that message in place (never send a second cancellation screen); the
        # running discovery updates the same message when it actually stops.
        text = render(discovery_cancelled_text(job.get("target") or "", job_id))
        markup = discovery_cancelled_markup()
        message = None
        for target in (q, getattr(q, "message", None)):
            method = getattr(target, "edit_message_text", None)
            if method is None:
                continue
            try:
                message = await method(
                    text, reply_markup=markup, parse_mode="HTML",
                    disable_web_page_preview=True,
                ) or q.message
                break
            except Exception as e:
                if "not modified" in str(e).lower():
                    message = q.message
                    break
        if message is None:
            message = await q.message.reply_text(
                text, reply_markup=markup, parse_mode="HTML",
                disable_web_page_preview=True,
            )
        screens.remember(q, message, "screen")
        return
    if not outcome["ok"]:
        await page_message(
            q, "Cannot Cancel",
            [design.warning(str(outcome["reason"])), design.note(f"Scan ID {job_id}.")],
            emoji=design.GLYPH["warning"],
        )
        return

    lines = [
        design.category(design.GLYPH["cancel"], "Scan Cancelled"), "",
        design.field("Scan ID", job["job_id"]),
        design.field("Target", job.get("target")),
        design.field("Type", job.get("scan_type")),
        design.field("Cancelled at", outcome.get("now")),
        "",
        design.note("The scan stopped and its scan is closed."),
    ]
    status_line = render("\n".join(lines))
    try:
        await say(q, status_line, markup=back_to_user_menu())
    except Exception as e:
        logger.exception("cancel message send failed: %s", e)


async def show_user_history(q, tg_id, page=1, per_page=8):
    from database.db import get_db
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    total_row = await db.fetchone(
        "SELECT COUNT(*) c FROM scan_jobs WHERE user_telegram_id=?", (tg_id,),
    )
    total = (total_row or {}).get("c", 0) or 0
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    offset = (page - 1) * per_page
    rows = await db.fetchall(
        "SELECT * FROM scan_jobs WHERE user_telegram_id=? "
        "ORDER BY id DESC LIMIT ? OFFSET ?",
        (tg_id, per_page, offset),
    )
    if not rows:
        await say(q, "<b>🗂️ MY SCAN HISTORY</b>\n\n<i>No scans yet.</i>", markup=back_to_user_menu())
        return
    lines = [
        design.category("🗂️", "My Scan History"), "",
        design.field("Page", f"{page} of {pages}"),
        design.field("Total scans", total),
        design.note("Tap a scan to reopen its report."),
    ]
    buttons = []
    for r in rows:
        glyph, _ = design.status_word(r["status"])
        lines.append("")
        lines.append(f"{glyph} {r['scan_type']} · {r['job_id']}")
        lines.append(f"{r['target']} · {r['status']} · {str(r['created_at'])[:16]}")
        buttons.append(InlineKeyboardButton(
            f"📂 {r['target'][:18]} · {r['status'][:10]}",
            callback_data=(
                f"dscan:{r['job_id']}:menu" if r["scan_type"] == "DISCOVERY"
                else f"scanview:{r['job_id']}:menu"
            ),
        ))
    rows_kb = [buttons[i:i + 2] for i in range(0, len(buttons), 2)]
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(
            "⬅️ Prev", callback_data=f"user:history:page:{page - 1}"
        ))
    if page < pages:
        nav.append(InlineKeyboardButton(
            "Next ➡️", callback_data=f"user:history:page:{page + 1}"
        ))
    if nav:
        rows_kb.append(nav)
    rows_kb.append([
        InlineKeyboardButton("◀️ Back to Section", callback_data="user:usermenu"),
        InlineKeyboardButton("🏠 Back to Main Dashboard", callback_data="user:menu"),
    ])
    await replace_screen(q, render("\n".join(lines)), markup=InlineKeyboardMarkup(rows_kb))


async def show_user_reports(q, tg_id, page=1, per_page=8):
    """List stored reports with working pagination, preview and exports."""
    from database.db import get_db
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    total_row = await db.fetchone(
        "SELECT COUNT(*) c FROM scan_jobs WHERE user_telegram_id=? AND status='COMPLETED'",
        (tg_id,),
    )
    total = (total_row or {}).get("c", 0) or 0
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    offset = (page - 1) * per_page
    rows = await db.fetchall(
        "SELECT job_id, scan_type, target, status, created_at FROM scan_jobs "
        "WHERE user_telegram_id=? AND status='COMPLETED' "
        "ORDER BY id DESC LIMIT ? OFFSET ?",
        (tg_id, per_page, offset),
    )
    if not rows:
        await page_message(
            q, "My Reports", [design.note("No completed reports yet.")],
            markup=back_to_user_menu(), emoji=design.GLYPH["report"],
        )
        return
    lines = [
        design.category(design.GLYPH["report"], "My Reports"), "",
        design.field("Page", f"{page} of {pages}"),
        design.field("Completed reports", total),
        design.note("Open a report or download its current export."),
    ]
    buttons = []
    for row in rows:
        lines.append("")
        lines.append(f"{design.GLYPH['report']} {row['scan_type']} · {row['job_id']}")
        lines.append(f"{row['target']} · {str(row['created_at'])[:16]}")
        prefix = "dscan" if row["scan_type"] == "DISCOVERY" else "scanview"
        buttons.append([
            InlineKeyboardButton(
                f"📂 {str(row['target'])[:18]}",
                callback_data=(
                    f"dscan:{row['job_id']}:menu" if prefix == "dscan"
                    else f"scanview:{row['job_id']}:menu"
                ),
            ),
            InlineKeyboardButton("📥 PDF", callback_data=f"export:{row['job_id']}:pdf"),
            InlineKeyboardButton("📝 TXT", callback_data=f"export:{row['job_id']}:txt"),
        ])
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(
            "⬅️ Prev", callback_data=f"user:reports:page:{page - 1}"
        ))
    if page < pages:
        nav.append(InlineKeyboardButton(
            "Next ➡️", callback_data=f"user:reports:page:{page + 1}"
        ))
    if nav:
        buttons.append(nav)
    buttons.append([
        InlineKeyboardButton("◀️ Back to Section", callback_data="user:usermenu"),
        InlineKeyboardButton("🏠 Back to Main Dashboard", callback_data="user:menu"),
    ])
    await replace_screen(q, render("\n".join(lines)), markup=InlineKeyboardMarkup(buttons))


async def show_account(q, tg_id):
    from security.auth import get_user
    u = await get_user(tg_id)
    if not u:
        await page_message(
            q, "My Account", [design.note("No account found.")],
            markup=back_to_user_menu(), emoji=design.GLYPH["user"],
        )
        return
    lines = [
        category_line("👤", "My Account"), "",
        design.field("Telegram ID", u["telegram_id"]),
        design.field("Username", u["username"]),
        design.field("State", u["state"]),
        design.field("Registered", u["created_at"]),
        design.field("Last activity", u["last_activity"]),
    ]
    await say(q, render("\n".join(lines)), markup=back_to_user_menu())


async def show_help(q):
    lines = [
        category_line("❓", "Help and Commands"), "",
        design.category("🔍", "Host Scanner"),
        design.field("Command", "/scan <host>"),
        design.category("🎛️", "Custom and Bulk"),
        design.field("Ports", "/ports <host> [ports]"),
        design.category("🖼️", "Image Scanner"),
        design.field("Command", "/image · or send a screenshot"),
        design.field("Output", "OCR targets → Host Scanner / Subdomain Discovery"),
        design.category("🌐", "WebSocket Test"),
        design.field("Command", "/ws <wss://endpoint>"),
        design.category("🔍", "Subdomain Discovery"),
        design.field("Command", "/discover <domain>"),
        design.category("🗂️", "History and Account"),
        design.field("History", "/history"),
        design.field("Account", "/account"),
        "",
        design.note("All tools are also available as buttons on the dashboard."),
    ]
    await say(q, render("\n".join(lines)), markup=back_to_user_menu())


# Admin helpers

def admin_page(title, lines, footer_lines=None):
    """One administrative page in the shared control-panel style."""
    body = design.admin_signature(title)
    body.append("")
    body.extend(lines)
    if footer_lines:
        body.append("")
        body.extend(footer_lines)
    return render("\n".join(body))


async def admin_overview(q):
    from database.db import get_db
    from bot.statistics import system_statistics
    db = await get_db()
    hosts = await db.fetchone("SELECT COUNT(*) c FROM registry_entries")
    scans = await db.fetchone("SELECT COUNT(*) c FROM scan_jobs")
    stats = await system_statistics()
    users = stats["users"]
    images = stats["image_scans"]
    host_scans = stats["host_scans"]
    discovery = stats["discovery"]
    lines = [
        design.category("📊", "Platform Totals"),
        design.field("Total users", users["total"]),
        design.field("Approved", users["approved"]),
        design.field("Pending", users["pending"]),
        design.field("Rejected", users["rejected"]),
        design.field("Blocked", users["blocked"]),
        design.field("Active users", users["active"]),
        design.field("Registry hosts", hosts["c"]),
        design.field("Total scans", scans["c"]),
        "",
        design.category("🖼️", "Image Scanner"),
        design.field("Total image scans", images["total"]),
        design.field("Completed", images["completed"]),
        design.field("Partial", images["partial"]),
        design.field("Failed", images["failed"]),
        design.field("Cancelled", images["cancelled"]),
        "",
        design.category("🖥️", "Host Scanner and Discovery"),
        design.field("Host scans", host_scans["total"]),
        design.field("Completed", host_scans["completed"]),
        design.field("Discovery operations", discovery["total"]),
        design.field("Verified discovered hosts", discovery["verified_hosts"]),
    ]
    await say(q, admin_page("System Overview", lines), markup=back_to_admin_menu())


async def admin_users_list(q, tg_id):
    from database.db import get_db
    from security.auth import has_permission
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    db = await get_db()
    rows = await db.fetchall("SELECT telegram_id, username, state, created_at FROM users ORDER BY id DESC LIMIT 30")
    if not rows:
        await page_message(
            q, "No Users", [design.note("No accounts were found.")],
            markup=back_to_admin_menu(), emoji=design.GLYPH["user"],
        )
        return
    pending = [r for r in rows if r['state'] == 'PENDING']
    others = [r for r in rows if r['state'] != 'PENDING']
    lines = []
    kb_rows = []
    if pending:
        lines.append(design.category("📝", "Pending Approvals"))
        lines.append(design.note(f"{len(pending)} pending requests awaiting action."))
        if await has_permission(tg_id, "user_management"):
            for r in pending[:4]:
                kb_rows.append([
                    InlineKeyboardButton(f"✅ Approve {r['telegram_id']}", callback_data=f"admin:approve:{r['telegram_id']}"),
                    InlineKeyboardButton(f"❌ Reject {r['telegram_id']}", callback_data=f"admin:reject:{r['telegram_id']}"),
                ])
            lines.append(design.note("Use the buttons below to approve or reject pending requests."))
        for r in pending:
            lines.append(f"{design.GLYPH['partial']} {r['telegram_id']} · @{r['username'] or '-'}")
            lines.append(f"{r['state']} · {str(r['created_at'])[:10]}")
            lines.append("")
    lines.append(design.note("Latest 30 accounts."))
    for r in others[:15]:
        glyph, _ = design.status_word(r["state"])
        lines.append("")
        lines.append(f"{glyph} {r['telegram_id']} · @{r['username'] or '-'}")
        lines.append(f"{r['state']} · {str(r['created_at'])[:10]}")
    lines.append("")
    lines.append(design.note("Commands: /approve <id>, /reject <id> [reason], /block <id>, /suspend <id>, /restore <id>."))
    if kb_rows:
        kb = InlineKeyboardMarkup(kb_rows)
        await say(q, admin_page("User Management", lines), markup=kb)
    else:
        await say(q, admin_page("User Management", lines), markup=back_to_admin_menu())


async def admin_registry_page(q, page=1):
    from registry.registry import get_registry_page
    rows, total = await get_registry_page(page=page, per_page=8)
    if not rows:
        await page_message(
            q, "Registry Empty", [design.note("No hosts have been registered yet.")],
            markup=back_to_admin_menu(), emoji=design.GLYPH["history"],
        )
        return
    lines = [design.note(f"Page {page} · total {total} hosts.")]
    for r in rows:
        lines.append("")
        lines.append(f"#{r['registry_number']} · {r['host']}")
        lines.append(f"IP: {r['resolved_ip']} · HTTP: {r['http_status']}")
        if r.get("submitted_by") is not None:
            submitter = str(r.get("submitted_by"))
            if r.get("submitted_username"):
                submitter += " (@" + str(r.get("submitted_username")).lstrip("@") + ")"
            lines.append(f"Submitted by: {submitter}")
        if r["server_tech"]:
            lines.append(design.note(r["server_tech"]))
    # pagination buttons
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    btns = []
    if page > 1:
        btns.append(InlineKeyboardButton("Prev", callback_data=f"admin:registry:page:{page-1}"))
    if page * 8 < total:
        btns.append(InlineKeyboardButton("Next", callback_data=f"admin:registry:page:{page+1}"))
    kb = InlineKeyboardMarkup([btns] if btns else []) if btns else None
    text = admin_page("Registry", lines)
    if kb:
        await say(q, text, markup=kb)
    else:
        await say(q, text, markup=back_to_admin_menu())


async def admin_scans(q):
    from database.db import get_db
    db = await get_db()
    rows = await db.fetchall("SELECT job_id, user_telegram_id, scan_type, target, status, created_at FROM scan_jobs ORDER BY id DESC LIMIT 20")
    if not rows:
        await page_message(
            q, "No Scans", [design.note("No scans have been recorded yet.")],
            markup=back_to_admin_menu(), emoji=design.GLYPH["scan"],
        )
        return
    lines = [design.note("Latest 20 scans.")]
    for r in rows:
        glyph, _ = design.status_word(r["status"])
        lines.append("")
        lines.append(f"{glyph} {r['job_id']} · {r['status']}")
        lines.append(f"{r['target'][:40]}")
        lines.append(design.note(f"{r['scan_type']} · user {r['user_telegram_id']}"))
    await say(q, admin_page("Scan Management", lines), markup=back_to_admin_menu())


async def admin_security(q):
    from database.db import get_db
    db = await get_db()
    alerts = await db.fetchall("SELECT * FROM alerts ORDER BY id DESC LIMIT 20")
    if not alerts:
        await page_message(
            q, "No Security Alerts", [design.note("No alerts have been raised.")],
            markup=back_to_admin_menu(), emoji=design.GLYPH["security"],
        )
        return
    lines = [design.note("Recent alerts.")]
    for a in alerts:
        lines.append("")
        lines.append(design.warning(f"[{a['severity']}] {a['title']}"))
        lines.append(design.note(str(a["created_at"])[:16]))
    await say(q, admin_page("Security Center", lines), markup=back_to_admin_menu())


async def admin_admins(q):
    from database.db import get_db
    db = await get_db()
    rows = await db.fetchall("SELECT telegram_id, is_primary_owner, permissions, active FROM administrators")
    lines = []
    for r in rows:
        lines.append(design.field("Administrator", r["telegram_id"]))
        lines.append(
            f"Primary owner: {design.flag(bool(r['is_primary_owner']))} · "
            f"Active: {design.flag(bool(r['active']))}"
        )
        lines.append(design.note(r["permissions"]))
        lines.append("")
    await say(q, admin_page("Administrators", lines), markup=back_to_admin_menu())


async def admin_reports(q):
    await page_message(
        q, "Reports and Analytics",
        [design.note("Use System Overview for the current totals.")],
        markup=back_to_admin_menu(), emoji=design.GLYPH["report"],
    )


async def admin_audit(q):
    from security.audit import get_audit_logs
    rows = await get_audit_logs(limit=20)
    if not rows:
        await page_message(
            q, "No Audit Logs", [design.note("No actions have been recorded yet.")],
            markup=back_to_admin_menu(), emoji=design.GLYPH["history"],
        )
        return
    lines = []
    for r in rows:
        lines.append(
            f"{str(r['timestamp'])[:16]} · {r['actor_telegram_id']} · {r['action']} {r['target_id'] or ''}"
        )
    await say(q, admin_page("Audit Logs", lines), markup=back_to_admin_menu())


async def admin_backup(q):
    await page_message(
        q, "Backup and Recovery",
        [design.note("Run /backup from the chat to create a backup.")],
        markup=back_to_admin_menu(), emoji=design.GLYPH["history"],
    )


async def admin_settings(q):
    from config.settings import Config
    s = Config.to_dict_safe()
    lines = ["System settings (safe):"]
    for k, v in s.items():
        lines.append(f"{k}={v}")
    await q.message.reply_text("\n".join(lines), reply_markup=back_to_admin_menu())


async def admin_providers(q):
    from intelligence.providers.provider_intel import key_status
    from intelligence.source_health.health import get_source_health
    ks = key_status()
    sh = get_source_health()
    lines = []
    for name, has_key in ks.items():
        status = sh.get(name, {}).get("status", "UNKNOWN") if isinstance(sh.get(name), dict) else sh.get(name, "UNKNOWN")
        lines.append(f"{name}: key {'SET' if has_key else 'MISSING'} · status {status}")
    await say(q, admin_page("Provider Health", lines, [design.note("Secrets are never shown.")]), markup=back_to_admin_menu())
