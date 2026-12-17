"""Callback query router."""
from bot.ui.emoji import get as _emoji_get
import logging
import re
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import ContextTypes
from security.auth import check_scan_access, is_admin, has_permission
from security.lockdown import user_actions_allowed
from config.settings import Config
from bot.keyboards.user_kb import (
    BACK, BACK_SECTION, MAIN_DASHBOARD, user_main_menu, full_user_menu,
    back_to_user_menu, scan_mode_kb, scan_input_kb, custom_scan_categories_kb,
    nav_row, back_row,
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
category_line = design.category

TAG_RE = re.compile(r"<[^>]+>")
JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
# Administrator prompts that expect the next plain-text message.  Any button
# press leaves that prompt, so stale input modes must not catch later scans.
ADMIN_TEXT_PROMPT_KEYS = (
    "admin_ua_mode", "admin_src_mode", "admin_emoji_mode", "admin_sys_mode",
    "admin_rep_mode", "admin_msg_mode", "admin_inv_edit",
)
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


# --- Shared session navigation stack ---------------------------------------

def _panel_for_callback(data):
    return "admin" if str(data or "").startswith("admin:") else "user"


def _is_nav_recordable(data):
    """Only read-only screens enter the Back stack, never actions."""
    data = str(data or "")
    if not data or data == "nav:back":
        return False
    if data.startswith(("export:", "access:", "request:")):
        return False
    if data.startswith("scan_cancel:"):
        return True
    if data.startswith("user:"):
        simple = {
            "user:menu", "user:usermenu", "user:host_scanner", "user:discovery",
            "user:ws", "user:sni", "user:history", "user:reports",
            "user:compare", "user:image", "user:account", "user:help",
            "user:invoices", "user:notifications", "user:invoices:history",
        }
        return data in simple or data.startswith((
            "user:history:page:", "user:reports:page:", "user:invoices:page:",
        ))
    if data.startswith("admin:"):
        excluded = (
            "admin:approve:", "admin:reject:", "admin:msg:compose:",
            "admin:msg:document:", "admin:msg:sendreport:", "admin:msg:retry:",
            "admin:msg:cancel", "admin:msg:search", "admin:inv:issue:",
            "admin:inv:cancel:", "admin:inv:proof:", "admin:inv:newfor:",
            "admin:inv:pay:", "admin:inv:cancelinput",
        )
        return not data.startswith(excluded)
    if data.startswith("dscan:"):
        parts = data.split(":")
        action = parts[2] if len(parts) > 2 else "menu"
        return action in ("menu", "home", "cat", "list", "intel", "preview")
    if data.startswith("scanview:"):
        parts = data.split(":")
        section = parts[2] if len(parts) > 2 else "menu"
        return section in (
            "menu", "full", "dns", "dnssec", "ip", "tech", "http", "tls",
            "security", "ports", "cdn", "perf", "related", "hotspot", "redirect",
        )
    if data.startswith("image:"):
        parts = data.split(":")
        action = parts[1] if len(parts) > 1 else ""
        return action in (
            "open", "targets", "target", "reports", "results", "history",
            "settings", "latest", "upload", "auto", "roots", "report",
        )
    if data.startswith("invoice:"):
        parts = data.split(":")
        action = parts[1] if len(parts) > 1 else ""
        return action in ("view", "payinfo", "payments", "history")
    if data.startswith("import:"):
        parts = data.split(":")
        action = parts[1] if len(parts) > 1 else "menu"
        return action in ("menu", "module", "history", "view")
    if data.startswith("scan:"):
        return data in ("scan:auto", "scan:custom", "scan:bulk")
    if data.startswith("notif:"):
        return True
    if data.startswith("daily:"):
        return False
    return False


def _reset_admin_nav(state):
    """Remove administrator history for a caller that is not an administrator."""
    if not isinstance(state, dict):
        return
    stacks = state.get("nav_stacks")
    if isinstance(stacks, dict):
        stacks.pop("admin", None)
    if state.get("nav_panel") == "admin":
        state["nav_panel"] = "user"


def _apply_navigation(data, state):
    """Record a screen in its panel stack, or resolve ``nav:back``."""
    if state is None:
        return data
    if data == "nav:back":
        current_panel = state.get("nav_panel") or "user"
        stacks = state.get("nav_stacks")
        if not isinstance(stacks, dict):
            stacks = {}
            state["nav_stacks"] = stacks
        stack = stacks.setdefault(current_panel, [])
        if stack:
            stack.pop()
        if stack:
            return stack[-1]
        return "admin:menu" if current_panel == "admin" else "user:menu"
    panel = _panel_for_callback(data)
    if str(data or "").startswith(("user:", "admin:")):
        state["nav_panel"] = panel
    if _is_nav_recordable(data):
        stacks = state.get("nav_stacks")
        if not isinstance(stacks, dict):
            stacks = {}
            state["nav_stacks"] = stacks
        stack = stacks.setdefault(panel, [])
        if not stack or stack[-1] != data:
            stack.append(data)
            del stack[:-30]
    return data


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
    from bot.handlers.start import panel_text, dashboard_identity
    if panel == "admin" and not admin:
        await _admin_only(q)
        return
    tg_id = getattr(getattr(q, "from_user", None), "id", None)
    identity, stats = await dashboard_identity(tg_id)
    username = getattr(getattr(q, "from_user", None), "username", None)
    if identity and not identity.get("username") and username:
        identity["username"] = username
    title = panel_text(
        admin and panel == "admin", admin_username=username,
        user_identity=identity, stats=stats,
    )
    markup = admin_main_menu() if panel == "admin" else user_main_menu(admin=admin)
    await replace_screen(q, title, markup=markup)


async def _admin_only(q):
    """The one response for an administrator-only screen."""
    await page_message(
        q, "Administrator Only",
        [
            "Administrators only. You do not have permission to access this section.",
        ],
        markup=back_to_user_menu(), emoji=design.GLYPH["denied"],
    )


async def show_full_menu(q, context, tg_id, admin_only=False):
    """Show an internal tools view; there are only two main panels.

    ``admin:full`` is the Admin Panel tools view.  ``user:usermenu`` opens the
    USER PANEL dashboard itself, never a competing third panel.
    """
    admin = await is_admin(tg_id)
    if admin_only:
        if not admin:
            await _admin_only(q)
            return
        lines = [
            (_emoji_get('brand.admin', '👑') + " DEIZZEN HOSTINTEL · ADMIN PANEL"),
            design.ADMIN_RULE,
            design.display("ALL ADMIN TOOLS"),
            "",
            design.note("Administrative sections and user pages for this account."),
        ]
        await replace_screen(
            q, render("\n".join(lines)), markup=admin_full_menu(),
        )
        return
    lines = [
        design.category(design.GLYPH["menu"], "Menu"), "",
        design.note("My Reports, Scan History, My Account, Notifications, Import, Help & Contact, Send Request and My Invoices."),
    ]
    await replace_screen(q, render("\n".join(lines)), markup=full_user_menu())


async def send_export(q, tg_id, job_id, fmt):
    """Send a stored report as a branded PDF, TXT or CSV file."""
    from bot.report_export import build_scan_export
    from bot.user_identity import get_user_identity

    if not _valid_job_id(job_id):
        await page_message(
            q, "Report Not Found",
            [design.warning("Run the scan again to create this report.")],
            markup=back_to_user_menu(),
            emoji=design.GLYPH["bad"],
        )
        return
    cached = await load_scan(job_id)
    if not cached or not isinstance(cached.get("result"), dict):
        await page_message(
            q, "Report Not Found",
            [design.warning("Run the scan again to create this report.")],
            markup=back_to_user_menu(),
            emoji=design.GLYPH["bad"],
        )
        return
    owner = cached.get("user_id")
    admin = await is_admin(tg_id)
    if owner is None:
        if not admin:
            await page_message(
                q, "Report Not Available",
                [design.warning("This report belongs to another user.")],
                markup=back_to_user_menu(),
                emoji=design.GLYPH["denied"],
            )
            return
        owner = tg_id
    elif owner != tg_id and not admin:
        await page_message(
            q, "Report Not Available",
            [design.warning("This report belongs to another user.")],
            markup=back_to_user_menu(),
            emoji=design.GLYPH["denied"],
        )
        return
    fmt = str(fmt or "txt").lower()
    if fmt not in ("pdf", "txt", "csv", "xlsx"):
        fmt = "txt"
    identity = await get_user_identity(owner)
    built = await build_scan_export(job_id, fmt, owner=identity, cached=cached)
    if not built:
        await page_message(
            q, "Export Not Available",
            [design.warning("This report could not be prepared for download.")],
            markup=back_to_user_menu(),
            emoji=design.GLYPH["bad"],
        )
        return
    doc, filename, _text = built
    from bot.ui.delivery import send_document_with_controls
    await send_document_with_controls(
        q.message, doc, filename,
        controls=back_to_user_menu(),
        info_text="\n".join([
            design.category("📥", "Report Download"),
            design.field("Reference", job_id),
            design.field("Format", fmt.upper()),
            design.field("File", filename),
            design.note("The report document follows this notification with report controls attached."),
        ]),
    )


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
                (_emoji_get('navigation.cancel', '❌') + " Cancel Scan"),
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
    nav_state = context.user_data if (
        context is not None and getattr(context, "user_data", None) is not None
    ) else None
    # Never record administrator callbacks for a caller that is not an
    # administrator.  A forged button or an old screen cannot build an admin
    # Back stack that later becomes usable.
    if str(data or "").startswith("admin:") and not await is_admin(tg_id):
        _reset_admin_nav(nav_state)
        await _admin_only(q)
        return
    data = _apply_navigation(data, nav_state)
    if context is not None and getattr(context, "user_data", None) is not None:
        state = context.user_data
        for key in ADMIN_TEXT_PROMPT_KEYS:
            state.pop(key, None)
        if not str(data or "").startswith(("user:", "admin:", "import:", "dscan:", "scanview:", "image:", "invoice:", "notif:")):
            pass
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
        if not str(data or "").startswith("import:"):
            state.pop("import_mode", None)
        if data != "user:ws":
            state.pop("ws_mode", None)
    logger.info(
        "callback: data=%s tg_id=%s chat=%s",
        data, tg_id, getattr(getattr(q, "message", None), "chat_id", None),
    )

    # Phase 1 admin feature callbacks are routed with their own server-side
    # permission checks.  Old compatibility callbacks fall through below.
    if str(data or "").startswith("admin:"):
        from bot.handlers.admin_router import route_admin
        if await route_admin(q, context, tg_id, data):
            return

    # User request history and details.
    if data.startswith("request:mine") or data.startswith("request:view:"):
        if not await user_actions_allowed(tg_id):
            await page_message(
                q, "Emergency Lockdown",
                [design.warning("User actions are paused during lockdown.")],
                markup=back_to_user_menu(), emoji=design.GLYPH["security"],
            )
            return
        allowed, reason = await check_scan_access(tg_id)
        if not allowed:
            await _deny(q, "Access Denied", f"Access not allowed: {reason}")
            return
        from bot.handlers.requests import show_my_requests, show_request_detail
        if data.startswith("request:view:"):
            await show_request_detail(q, tg_id, data.split(":", 2)[2])
        else:
            page = 1
            if ":" in data:
                try:
                    page = max(1, int(data.rsplit(":", 1)[-1]))
                except (TypeError, ValueError):
                    page = 1
            await show_my_requests(q, tg_id, page)
        return

    # Report files are sent only on request (PDF / TXT buttons after a scan).
    if data.startswith("export:"):
        if not await user_actions_allowed(tg_id):
            await page_message(
                q, "Emergency Lockdown",
                [design.warning("User actions are paused during lockdown.")],
                markup=back_to_user_menu(),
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
        if not _valid_job_id(job_id):
            await _deny(q, "Invalid Request", "The report reference is invalid.")
            return
        if fmt == "menu":
            await page_message(
                q, "Download Report",
                [
                    design.field("Report", job_id),
                    design.note("Choose the download format for this report."),
                ],
                markup=InlineKeyboardMarkup([
                    [
                        InlineKeyboardButton((_emoji_get('reports.pdf', '📄') + " PDF"), callback_data=f"export:{job_id}:pdf"),
                        InlineKeyboardButton((_emoji_get('reports.txt', '📝') + " TXT"), callback_data=f"export:{job_id}:txt"),
                    ],
                    [
                        InlineKeyboardButton((_emoji_get('reports.csv', '📊') + " CSV"), callback_data=f"export:{job_id}:csv"),
                        InlineKeyboardButton((_emoji_get('ui.excel_11eb15', '📗') + " Excel XLSX"), callback_data=f"export:{job_id}:xlsx"),
                    ],
                    [InlineKeyboardButton(
                        (_emoji_get('navigation.back', '↩️') + " Back"), callback_data="nav:back",
                    )],
                ]),
                emoji=_emoji_get('reports.download', '📥'),
            )
            return
        if fmt not in ("pdf", "txt", "csv", "xlsx"):
            fmt = "txt"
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
                (_emoji_get('ui.your_access_request_has_been_f38348', '💙') + " Your access request has been received!"),
                "",
                "Our administrator will review your request shortly.",
                "",
                (_emoji_get('ui.thank_you_your_patience_you_bb638f', '⏳') + " Thank you for your patience. You'll be notified when access is approved."),
            ],
            emoji=(_emoji_get('ui.glyph_blue_heart_14a648', '💙')),
        )
        from security.audit import log_audit
        await log_audit(tg_id, "access_requested", "user", tg_id)
        return

    # Dashboards are reused, so repeated taps do not pile up duplicate panels.
    if data in ("user:menu", "admin:menu"):
        admin = await is_admin(tg_id)
        if data == "admin:menu" and not admin:
            _reset_admin_nav(nav_state)
            await _admin_only(q)
            return
        # Show the panel that was actually selected.  An administrator keeps
        # both panels, but User Panel is the user dashboard, not the control
        # panel.
        await show_panel(
            q, context, admin, panel="admin" if data == "admin:menu" else "user",
        )
        return

    # Internal tools views.  These are not third panels.
    if data == "user:usermenu":
        await show_full_menu(q, context, tg_id)
        return
    if data == "admin:full":
        if not await is_admin(tg_id):
            _reset_admin_nav(nav_state)
            await _admin_only(q)
            return
        await show_full_menu(q, context, tg_id, admin_only=True)
        return

    # Scan callbacks are protected even when invoked directly.
    if data.startswith("scan:"):
        if not await user_actions_allowed(tg_id):
            await page_message(
                q, "Emergency Lockdown",
                [design.warning("User actions are paused during lockdown.")],
                markup=back_to_user_menu(),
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
                markup=back_to_user_menu(),
                emoji=design.GLYPH["denied"],
            )
            return

    # User access check for user features.  The dashboard shows the User Panel
    # to administrators too, so the same scan access rule applies here.
    if (data.startswith("user:") or data.startswith("import:")
            or data.startswith("invoice:")):
        if not await user_actions_allowed(tg_id):
            await page_message(
                q, "Emergency Lockdown",
                [design.warning("User actions are paused during lockdown.")],
                markup=back_to_user_menu(),
                emoji=design.GLYPH["security"],
            )
            return
        allowed, reason = await check_scan_access(tg_id)
        if not allowed:
            await page_message(
                q, "Access Denied",
                [design.warning(f"Access not allowed: {reason}")],
                markup=back_to_user_menu(),
                emoji=design.GLYPH["denied"],
            )
            return
        if data.startswith("import:"):
            from bot.handlers.import_ops import handle_import_callback
            await handle_import_callback(q, context, tg_id, data)
            return
        if data.startswith("user:invoices"):
            from bot.handlers.invoice_ops import show_user_invoices
            if data == "user:invoices:history":
                await show_user_invoices(q, tg_id, 1, history=True)
                return
            page = 1
            if data.startswith("user:invoices:page:"):
                try:
                    page = max(1, int(data.rsplit(":", 1)[-1]))
                except (TypeError, ValueError):
                    page = 1
            await show_user_invoices(q, tg_id, page)
            return
        if data.startswith("invoice:"):
            from bot.handlers.invoice_ops import handle_invoice_callback
            await handle_invoice_callback(q, context, tg_id, data)
            return
        if data == "user:notifications":
            from bot.ui.notifications_view import centre_lines, category_buttons
            from notifications import centre
            counts = await centre.unread_counts(tg_id)
            await replace_screen(
                q, render("\n".join(centre_lines(counts))),
                markup=category_buttons(with_nav=True),
            )
            return

    # Admin actions require admin
    if data.startswith("admin:"):
        if not await is_admin(tg_id):
            _reset_admin_nav(nav_state)
            await _admin_only(q)
            return
        perm_map = {
            "admin:users": "user_management",
            "admin:approve": "user_management",
            "admin:reject": "user_management",
            "admin:message": "user_management",
            "admin:msg": "user_management",
            "admin:admins": "system_operations",
            "admin:security": "security_monitoring",
            "admin:backup": "system_operations",
            "admin:settings": "system_operations",
            "admin:scans": "scan_management",
            "admin:reports": "reports_analytics",
            "admin:audit": "security_monitoring",
            "admin:registry": "scan_management",
            "admin:invoices": "reports_analytics",
            "admin:inv": "reports_analytics",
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
                markup=back_to_admin_menu(),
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

    if data.startswith("daily:"):
        if not await user_actions_allowed(tg_id):
            await page_message(
                q, "Emergency Lockdown",
                [design.warning("User actions are paused during lockdown.")],
                markup=back_to_user_menu(),
                emoji=design.GLYPH["security"],
            )
            return
        allowed, reason = await check_scan_access(tg_id)
        if not allowed:
            await _deny(q, "Access Denied", f"Access not allowed: {reason}")
            return
        from bot.handlers.daily_ops import handle_daily_callback
        await handle_daily_callback(q, context, tg_id, data)
        return

    if data.startswith("dscan:"):
        if not await user_actions_allowed(tg_id):
            await page_message(
                q, "Emergency Lockdown",
                [design.warning("User actions are paused during lockdown.")],
                markup=back_to_user_menu(),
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
                markup=back_to_user_menu(),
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
            design.note((_emoji_get('ui.domain_hostname_url_ip_address_2a770e', '🔎') + " Domain, hostname, URL or IP address.")),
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
        if context is not None and getattr(context, "user_data", None) is not None:
            context.user_data["ws_mode"] = True
        lines = [
            design.category((_emoji_get('ui.glyph_globe_with_meridians_c21061', '🌐')), "WebSocket Tester"), "",
            design.field("Endpoint", "wss://host/path or ws://host/path"),
            "",
            design.note("Send the WebSocket endpoint as your next message."),
            design.note("The tester reports handshake, HTTP status, TLS/SNI and timing."),
        ]
        await replace_screen(q, render("\n".join(lines)), markup=back_to_user_menu())
    elif data == "user:history" or data.startswith("user:history:page:"):
        page = data.rsplit(":", 1)[-1] if data.startswith("user:history:page:") else "1"
        try:
            page_number = max(1, int(page))
        except (TypeError, ValueError):
            page_number = 1
        await show_user_history(q, tg_id, page_number)
    elif data == "user:history:export":
        from reports.xlsx_report import history_xlsx
        from bot.user_identity import get_user_identity
        rows = await _history_export_rows(tg_id)
        identity = await get_user_identity(tg_id)
        doc = history_xlsx(rows, owner=identity)
        await q.message.reply_document(document=doc, filename="scan-history.xlsx")
    elif data == "user:compare":
        # Legacy Compare Scans callback stays harmless: no comparison screen
        # and no data are exposed after the feature was removed from the UI.
        lines = [
            design.category(design.GLYPH["denied"], "Feature Not Available"), "",
            design.note("Compare Scans is not available in the Phase 1 user interface."),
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
            design.note((_emoji_get('ui.example_example_org_d23342', '💡') + " Example: example.org")),
        ]
        await replace_screen(q, render("\n".join(lines)), markup=scan_input_kb())
    elif data == "scan:custom":
        custom_selections.setdefault(tg_id, set())
        lines = [
            design.category((_emoji_get('ui.glyph_control_knobs_9a013e', '🎛️')), "Custom Scan"), "",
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
            design.category((_emoji_get('ui.glyph_control_knobs_9a013e', '🎛️')), "Custom Scan"), "",
            design.note("Select the scan categories to include."),
        ]
        await replace_screen(q, render("\n".join(lines)), markup=custom_scan_categories_kb(s))
    elif data == "scan:custom:run":
        selected = sorted(custom_selections.get(tg_id, set()))
        if not selected:
            await page_message(
                q, "Select Scan Categories",
                [
                    design.warning("Select at least one scan category before running."),
                    design.note("Tap one or more categories to mark them selected."),
                ],
                markup=custom_scan_categories_kb(custom_selections.get(tg_id, set())),
                emoji=(_emoji_get('ui.glyph_control_knobs_9a013e', '🎛️')),
            )
            return
        context.user_data["scan_mode"] = "custom"
        context.user_data["scan_cats"] = selected
        custom_selections.pop(tg_id, None)
        lines = [
            design.category((_emoji_get('ui.glyph_control_knobs_9a013e', '🎛️')), "Custom Scan"), "",
            design.note("Send the domain, hostname, URL or IP address to scan."),
            design.note((_emoji_get('ui.example_example_org_d23342', '💡') + " Example: example.org")),
        ]
        await replace_screen(q, render("\n".join(lines)), markup=scan_input_kb())
    elif data == "scan:bulk":
        context.user_data["scan_mode"] = "bulk"
        lines = [
            design.category((_emoji_get('ui.glyph_package_221887', '📦')), "Bulk Scan"), "",
            design.field("Format", "one host per line"),
            design.note("Example: example.com then example.org on the next line."),
        ]
        await replace_screen(q, render("\n".join(lines)), markup=scan_input_kb())
    elif data.startswith("scan_cancel:"):
        await handle_scan_cancel(q, tg_id, data)
    elif data.startswith("scan_discover:"):
        # Host Scanner -> Subdomain Discovery using the scanned host/domain.
        if not await user_actions_allowed(tg_id):
            await page_message(
                q, "Emergency Lockdown",
                [design.warning("User actions are paused during lockdown.")],
                markup=back_to_user_menu(),
                emoji=design.GLYPH["security"],
            )
            return
        allowed, reason = await check_scan_access(tg_id)
        if not allowed:
            await _deny(q, "Access Denied", f"Access not allowed: {reason}")
            return
        job_id = data.split(":", 1)[1] if ":" in data else ""
        if not _valid_job_id(job_id):
            await _deny(q, "Invalid Request", "The scan reference is invalid.")
            return
        cached = get_scan(job_id) or await load_scan(job_id)
        if not cached or not isinstance(cached.get("result"), dict):
            await show_scan_state(q, tg_id, job_id)
            return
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
        if scan.get("image_origin"):
            await page_message(
                q, "Image Scanner Report",
                [design.warning(
                    "Use Discover Subdomains from the Image Scanner report."
                )],
                markup=scan_result_menu(job_id, "HOST_SCAN", image=scan.get("image_origin")),
                emoji=_emoji_get('ui.glyph_frame_with_picture_91a642', '🖼️'),
            )
            return
        target = str(scan.get("target") or scan.get("host") or "").strip()
        if not target:
            await page_message(
                q, "Discovery Unavailable",
                [design.warning("This scan has no stored host or domain.")],
                markup=back_to_user_menu(), emoji=design.GLYPH["warning"],
            )
            return
        discovery_target = target
        try:
            from urllib.parse import urlparse
            raw_host = target.split("://", 1)[1].split("/", 1)[0] if "://" in target else target
            raw_host = raw_host.split("@")[-1].split(":", 1)[0]
            from discovery.subdomain_discovery.subdomain_discovery import (
                normalise_host, registrable_domain,
            )
            cleaned = normalise_host(raw_host)
            root = registrable_domain(cleaned) if cleaned else ""
            discovery_target = root or cleaned or target
        except Exception:
            discovery_target = target
        await clear_keyboard(q)
        await q.message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["discovery"], "Starting Subdomain Discovery"), "",
                design.field("Target", discovery_target),
                design.field("Host scan", job_id),
                design.note("Discovery uses the scanned domain and keeps a link back to this report."),
            ])),
            parse_mode="HTML",
        )
        from bot.handlers.discover_ops import run_discovery
        from bot.handlers.scan_ref import new_scan_ref
        discovery_job_id = new_scan_ref()
        if context is not None and getattr(context, "user_data", None) is not None:
            context.user_data["discovery_origin:%s" % discovery_job_id] = {
                "origin": "host_scan",
                "host_scan_id": job_id,
                "back_callback": f"scanview:{job_id}:menu",
            }
        fake_update = type("DiscoveryHandoffUpdate", (), {
            "effective_user": q.from_user,
            "effective_message": q.message,
            "message": q.message,
        })()
        await run_discovery(
            fake_update, context, discovery_target, job_id=discovery_job_id,
        )
    elif data.startswith("scanview:"):
        # Independent authorization: hidden buttons and prior navigation are not trusted.
        if not await user_actions_allowed(tg_id):
            await page_message(
                q, "Emergency Lockdown",
                [design.warning("User actions are paused during lockdown.")],
                markup=back_to_user_menu(),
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
        # An Image Scanner host report keeps its own navigation context even
        # when an older cache entry has no scan-kind metadata.
        image_origin = None if discovery else (scan.get("image_origin") or None)
        if image_origin and section not in ("menu", "full"):
            # An Image Scanner report never opens a Host Scanner technical
            # section or its Rescan action.  Keep the Image-only report menu.
            await page_message(
                q, "Image Scanner Report",
                [design.warning(
                    "That Host Scanner section is not available from an Image Scanner report."
                )],
                markup=scan_result_menu(job_id, "HOST_SCAN", image=image_origin),
                emoji=_emoji_get('ui.glyph_frame_with_picture_91a642', '🖼️'),
            )
            return
        kind = cached.get("kind") or scan.get("kind") or "HOST_SCAN"
        dead_host = (
            kind == "HOST_SCAN" and not discovery
            and not image_origin and host_is_dead(scan)
        )
        if dead_host and section not in ("menu", "full"):
            # A stale button from a dead-host report must not open an
            # investigation that needs a reachable service.
            await page_message(
                q, "Host Not Reachable",
                [design.warning(DEAD_HOST_MESSAGE)],
                markup=InlineKeyboardMarkup([
                    [InlineKeyboardButton(
                        (_emoji_get('ui.subdomain_discovery_d83260', '🔎') + " Subdomain Discovery"), callback_data=f"scan_discover:{job_id}",
                    )],
                    back_row(),
                    nav_row("user:usermenu", include_back=False),
                ]),
                emoji=design.GLYPH["bad"],
            )
            return
        if section == "menu":
            cancellable = kind in ("HOST_SCAN", "PORT_SCAN") and cached.get("result", {}).get("status") in ("RUNNING", "PENDING", "STARTED")
            await replace_report(
                q, exec_summary(scan),
                markup=scan_result_menu(
                    job_id, kind, cancellable=cancellable,
                    discovery=discovery, image=image_origin,
                    provider=bool(scan.get("provider_intel")),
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
            rescan_kwargs = {"discovery_origin": discovery}
            if image_origin:
                rescan_kwargs["image_origin"] = image_origin
            await run_single_scan(
                type("RescanUpdate", (), {
                    "effective_user": q.from_user,
                    "effective_message": q.message,
                })(),
                context, str(target), "auto", [], **rescan_kwargs,
            )
            return
        if section == "full" and image_origin:
            await replace_report(
                q, "\n".join(section_pages(scan, "full", cached)),
                markup=scan_result_menu(
                    job_id, kind, image=image_origin,
                ),
            )
            return
        if section == "full" and discovery:
            # The handoff report has no section navigation, so the complete
            # report is delivered as consecutive pages instead of hiding all
            # but the first behind a pagination control that is not offered.
            await replace_report(
                q, "\n".join(section_pages(scan, "full", cached)),
                markup=scan_result_menu(
                    job_id, kind, discovery=discovery,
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
                    image=image_origin,
                ) if last else None,
                parse_mode="HTML",
                disable_web_page_preview=True,
            )
        if message is not None:
            screens.remember(q, message, "report")

    # Admin
    elif data == "admin:invoices" or data.startswith("admin:inv:"):
        from bot.handlers.invoice_ops import handle_invoice_callback
        await handle_invoice_callback(q, context, tg_id, data)
    elif data == "admin:msg:history" or data.startswith("admin:msg:history:"):
        from bot.handlers.admin_messages import show_admin_delivery_history
        tail = data.split("admin:msg:history", 1)[-1].strip(":")
        page = 1
        status = None
        if tail.lower() in ("failed", "delivered"):
            status = tail.upper()
        elif tail.startswith("page:"):
            try:
                page = max(1, int(tail.split(":", 1)[1]))
            except (TypeError, ValueError):
                page = 1
        await show_admin_delivery_history(q, page, status)
    elif data.startswith("admin:msg:retry:"):
        from bot.handlers.admin_messages import retry_delivery
        delivery_id = data.split("admin:msg:retry:", 1)[-1]
        bot = getattr(context, "bot", None)
        result = await retry_delivery(bot, delivery_id) if bot is not None else {
            "ok": False, "error": "Telegram bot is not available.",
        }
        if result.get("ok"):
            await page_message(
                q, "Delivery Retried",
                [
                    design.field("Delivery reference", result.get("delivery_id")),
                    design.field("Telegram message ID", result.get("message_id")),
                    design.note("Telegram accepted the delivery on retry."),
                ],
                markup=InlineKeyboardMarkup([[ InlineKeyboardButton((_emoji_get('ui.delivery_history_e5e572', '📜') + " Delivery History"), callback_data="admin:msg:history") ],
                             *InlineKeyboardMarkup([[InlineKeyboardButton(("%s Admin Panel" % _emoji_get("brand.admin", '👑')), callback_data="admin:menu")]]).inline_keyboard,
                             *[list(row) for row in back_to_admin_menu().inline_keyboard]]),
                emoji=design.GLYPH["ok"],
            )
        else:
            await page_message(
                q, "Retry Not Completed",
                [design.warning(str(result.get("error") or "Telegram rejected the delivery.")[:300])],
                markup=InlineKeyboardMarkup([[ InlineKeyboardButton((_emoji_get('ui.delivery_history_e5e572', '📜') + " Delivery History"), callback_data="admin:msg:history") ],
                             *InlineKeyboardMarkup([[InlineKeyboardButton(("%s Admin Panel" % _emoji_get("brand.admin", '👑')), callback_data="admin:menu")]]).inline_keyboard,
                             *[list(row) for row in back_to_admin_menu().inline_keyboard]]),
                emoji=design.GLYPH["bad"],
            )
    elif data == "admin:msg:cancel":
        from bot.handlers.admin_messages import show_admin_message_home
        await show_admin_message_home(q, tg_id, 1)
    elif data == "admin:message" or data.startswith("admin:message:page:"):
        from bot.handlers.admin_messages import show_admin_message_home
        try:
            page = int(data.rsplit(":", 1)[-1]) if ":page:" in data else 1
        except (TypeError, ValueError):
            page = 1
        await show_admin_message_home(q, tg_id, page)
    elif data.startswith("admin:msg:user:"):
        from bot.handlers.admin_messages import show_admin_user_message_menu
        try:
            target_id = int(data.rsplit(":", 1)[-1])
        except (TypeError, ValueError):
            target_id = 0
        await show_admin_user_message_menu(q, tg_id, target_id)
    elif data.startswith("admin:msg:reports:"):
        from bot.handlers.admin_messages import show_admin_user_reports
        try:
            target_id = int(data.rsplit(":", 1)[-1])
        except (TypeError, ValueError):
            target_id = 0
        await show_admin_user_reports(q, tg_id, target_id)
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
                lines.append(design.bullet(f"{_emoji_get('ui.glyph_card_index_dividers_e82c39', '🗂️')} {subject} — {created}"))
                if detail:
                    lines[-1] += f": {detail}"
            if len(cat_notifs) > 8:
                lines.append(design.note(f"…and {len(cat_notifs) - 8} more"))
            lines.append("")
        total_unread = await total_unread(tg_id)
        lines.append(design.category((_emoji_get('ui.glyph_gear_0de6be', '⚙️')), f"Total unread: {total_unread}"))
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
            markup=back_to_user_menu(),
            emoji=design.GLYPH["warning"],
        )
        return

    if not await user_actions_allowed(tg_id):
        await page_message(
            q, "Emergency Lockdown",
            [design.warning("User actions are paused during lockdown.")],
            markup=back_to_user_menu(),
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
            markup=back_to_user_menu(),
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
                markup=back_to_user_menu(),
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
            markup=back_to_user_menu(),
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


async def _image_history_rows(tg_id, limit=500):
    """Rows from the Image Scanner store, with root domains for identity."""
    try:
        from image_scanner import store
        rows, _page, _pages, _total = await store.history(tg_id, 1, limit)
        return rows or []
    except Exception as e:
        logger.debug("image history merge skipped: %s", e)
        return []


def _image_identity(row):
    roots = row.get("root_domains") or []
    name = str(row.get("filename") or "image")
    if roots:
        suffix = roots[0] + ((" + %d more" % (len(roots) - 1)) if len(roots) > 1 else "")
        return "%s (%s)" % (name, suffix)
    return "%s (no public domain)" % name


def _history_type_label(kind):
    return {
        "HOST_SCAN": "Host Scanner",
        "DISCOVERY": "Subdomain Discovery",
        "IMAGE_SCAN": "Image Scanner",
        "PORT_SCAN": "Port & Service Scanner",
        "WS_TEST": "WebSocket Tester",
        "SNI_SCAN": "TLS & SNI Scanner",
    }.get(str(kind or "").upper(), str(kind or "Scan"))


async def _history_export_rows(tg_id):
    from database.db import get_db
    db = await get_db()
    scan_rows = await db.fetchall(
        "SELECT job_id, scan_type, target, status, created_at FROM scan_jobs "
        "WHERE user_telegram_id=? ORDER BY id DESC LIMIT 1000", (tg_id,),
    )
    rows = [{
        "ref": row.get("job_id"),
        "kind": _history_type_label(row.get("scan_type")),
        "target": row.get("target") or "-",
        "status": row.get("status") or "UNKNOWN",
        "created_at": row.get("created_at") or "",
    } for row in scan_rows]
    for row in await _image_history_rows(tg_id):
        rows.append({
            "ref": row.get("image_scan_id"),
            "kind": "Image Scanner",
            "target": _image_identity(row),
            "status": row.get("status") or "UNKNOWN",
            "created_at": row.get("created_at") or "",
        })
    rows.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
    return rows


async def show_user_history(q, tg_id, page=1, per_page=8):
    from database.db import get_db
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    scan_rows = await db.fetchall(
        "SELECT job_id, scan_type, target, status, created_at FROM scan_jobs "
        "WHERE user_telegram_id=? ORDER BY id DESC LIMIT 500", (tg_id,),
    )
    image_rows = await _image_history_rows(tg_id)
    items = []
    for row in scan_rows:
        items.append({
            "kind": str(row.get("scan_type") or "HOST_SCAN").upper(),
            "ref": row.get("job_id"),
            "target": row.get("target") or "-",
            "status": row.get("status") or "UNKNOWN",
            "created_at": row.get("created_at") or "",
            "callback": (
                "dscan:%s:menu" % row.get("job_id")
                if str(row.get("scan_type") or "").upper() == "DISCOVERY"
                else "scanview:%s:menu" % row.get("job_id")
            ),
        })
    for row in image_rows:
        items.append({
            "kind": "IMAGE_SCAN",
            "ref": row.get("image_scan_id"),
            "target": _image_identity(row),
            "status": row.get("status") or "UNKNOWN",
            "created_at": row.get("created_at") or "",
            "callback": "image:open:%s" % row.get("image_scan_id"),
        })
    items.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
    total = len(items)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    start = (page - 1) * per_page
    shown = items[start:start + per_page]
    if not shown:
        await page_message(
            q, "My Scan History", [design.note("No scans yet.")],
            markup=back_to_user_menu(), emoji=design.GLYPH["history"],
        )
        return
    lines = [
        design.category((_emoji_get('ui.glyph_card_index_dividers_e82c39', '🗂️')), "My Scan History"), "",
        design.field("Page", "%d of %d" % (page, pages)),
        design.field("Total scans", total),
        design.note("Tap a scan to reopen its saved record."),
    ]
    rows_kb = []
    pair = []
    for item in shown:
        glyph, _ = design.status_word(item["status"])
        lines.append("")
        lines.append("%s %s · %s" % (
            glyph, _history_type_label(item["kind"]), item["ref"],
        ))
        lines.append("%s · %s · %s" % (
            str(item["target"])[:120], item["status"],
            str(item["created_at"])[:16].replace("T", " "),
        ))
        pair.append(InlineKeyboardButton(
            "%s %s" % (glyph, str(item["target"])[:22]),
            callback_data=item["callback"],
        ))
        if len(pair) == 2:
            rows_kb.append(pair)
            pair = []
    if pair:
        rows_kb.append(pair)
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(
            ("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="user:history:page:%d" % (page - 1),
        ))
    if page < pages:
        nav.append(InlineKeyboardButton(
            ("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="user:history:page:%d" % (page + 1),
        ))
    if nav:
        rows_kb.append(nav)
    rows_kb.append([InlineKeyboardButton(
        (_emoji_get('ui.export_history_excel_a2ea76', '📗') + " Export History (Excel)"), callback_data="user:history:export",
    )])
    rows_kb.append(back_row())
    rows_kb.append([
        InlineKeyboardButton(("%s Back to Section" % _emoji_get("navigation.back_section", "↩️")), callback_data="user:usermenu"),
        InlineKeyboardButton(("%s Back to Main Dashboard" % _emoji_get("navigation.dashboard", '🏠')), callback_data="user:menu"),
    ])
    await replace_screen(q, render("\n".join(lines)), markup=InlineKeyboardMarkup(rows_kb))


async def show_user_reports(q, tg_id, page=1, per_page=8):
    """The user's own eligible reports, with PDF, TXT and CSV exports."""
    from database.db import get_db
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    scan_rows = await db.fetchall(
        "SELECT job_id, scan_type, target, status, created_at FROM scan_jobs "
        "WHERE user_telegram_id=? AND status IN ('COMPLETED','PARTIAL') "
        "ORDER BY id DESC LIMIT 500", (tg_id,),
    )
    image_rows = [
        row for row in await _image_history_rows(tg_id)
        if str(row.get("status") or "").upper() in ("COMPLETED", "PARTIAL")
    ]
    items = []
    for row in scan_rows:
        kind = str(row.get("scan_type") or "HOST_SCAN").upper()
        ref = row.get("job_id")
        items.append({
            "kind": kind, "ref": ref,
            "target": row.get("target") or "-",
            "status": row.get("status") or "UNKNOWN",
            "created_at": row.get("created_at") or "",
            "open_cb": (
                "dscan:%s:menu" % ref if kind == "DISCOVERY"
                else "scanview:%s:menu" % ref
            ),
            "download_cb": "export:%s:menu" % ref,
        })
    for row in image_rows:
        ref = row.get("image_scan_id")
        items.append({
            "kind": "IMAGE_SCAN", "ref": ref,
            "target": _image_identity(row),
            "status": row.get("status") or "UNKNOWN",
            "created_at": row.get("created_at") or "",
            "open_cb": "image:open:%s" % ref,
            "download_cb": "image:export:%s:menu" % ref,
        })
    items.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
    total = len(items)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    shown = items[(page - 1) * per_page:page * per_page]
    if not shown:
        await page_message(
            q, "My Reports", [design.note("No completed reports yet.")],
            markup=back_to_user_menu(), emoji=design.GLYPH["report"],
        )
        return
    lines = [
        design.category(design.GLYPH["report"], "My Reports"), "",
        design.field("Page", "%d of %d" % (page, pages)),
        design.field("Saved reports", total),
        design.note("Open a report or download PDF, TXT or CSV."),
        design.note("Every report belongs to the account that owns the scan."),
    ]
    buttons = []
    for item in shown:
        glyph, _ = design.status_word(item["status"])
        lines.append("")
        lines.append("%s %s · %s" % (
            design.GLYPH["report"], _history_type_label(item["kind"]), item["ref"],
        ))
        lines.append("%s · %s · %s" % (
            str(item["target"])[:120], item["status"],
            str(item["created_at"])[:16].replace("T", " "),
        ))
        buttons.append([InlineKeyboardButton(
            ("%s " + _emoji_get('ui.glyph_open_file_folder_ccb8de', '📂') + " %s") % (glyph, str(item["target"])[:28]),
            callback_data=item["open_cb"],
        )])
        buttons.append([InlineKeyboardButton(
            (_emoji_get('reports.download', '📥') + " Download"),
            callback_data=item["download_cb"],
        )])
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(
            ("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="user:reports:page:%d" % (page - 1),
        ))
    if page < pages:
        nav.append(InlineKeyboardButton(
            ("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="user:reports:page:%d" % (page + 1),
        ))
    if nav:
        buttons.append(nav)
    buttons.append(back_row())
    buttons.append([
        InlineKeyboardButton(("%s Back to Section" % _emoji_get("navigation.back_section", "↩️")), callback_data="user:usermenu"),
        InlineKeyboardButton(("%s Back to Main Dashboard" % _emoji_get("navigation.dashboard", '🏠')), callback_data="user:menu"),
    ])
    await replace_screen(q, render("\n".join(lines)), markup=InlineKeyboardMarkup(buttons))


async def show_account(q, tg_id):
    from security.auth import get_user
    from database.db import get_db
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    u = await get_user(tg_id)
    if not u or int(u.get("telegram_id") or 0) != int(tg_id):
        await page_message(
            q, "My Account", [design.note("No account found.")],
            markup=back_to_user_menu(), emoji=design.GLYPH["user"],
        )
        return
    db = await get_db()

    async def _count(sql, params):
        try:
            row = await db.fetchone(sql, params)
            return int((row or {}).get("c") or 0)
        except Exception:
            return 0

    host_total = await _count(
        "SELECT COUNT(*) c FROM scan_jobs WHERE user_telegram_id=?", (tg_id,),
    )
    host_completed = await _count(
        "SELECT COUNT(*) c FROM scan_jobs WHERE user_telegram_id=? AND status='COMPLETED'",
        (tg_id,),
    )
    discovery_total = await _count(
        "SELECT COUNT(*) c FROM scan_jobs WHERE user_telegram_id=? AND scan_type='DISCOVERY'",
        (tg_id,),
    )
    image_total = await _count(
        "SELECT COUNT(*) c FROM image_scans WHERE user_telegram_id=?", (tg_id,),
    )
    image_reports = await _count(
        "SELECT COUNT(*) c FROM image_scans WHERE user_telegram_id=? "
        "AND status IN ('COMPLETED','PARTIAL')", (tg_id,),
    )
    try:
        from notifications.centre import total_unread
        unread = await total_unread(tg_id)
    except Exception:
        unread = 0
    username = str(u.get("username") or "").strip()
    if username and not username.startswith("@"):
        username = "@" + username
    glyph, state_word = design.status_word(u.get("state"))
    lines = [
        category_line((_emoji_get('ui.glyph_bust_in_silhouette_ec12ea', '👤')), "My Account"), "",
        design.field("Telegram ID", u.get("telegram_id")),
        design.field("Username", username or "-"),
        design.field("Display name", u.get("display_name") or "-"),
        design.field("Account state", "%s %s" % (glyph, state_word)),
        design.field("Registered", str(u.get("created_at") or "-")[:16]),
        design.field("Last activity", str(u.get("last_activity") or "-")[:16]),
        "",
        design.category((_emoji_get('ui.glyph_bar_chart_f63294', '📊')), "Personal Activity"),
        design.field("Host scans", host_total),
        design.field("Completed scans", host_completed),
        design.field("Discovery sessions", discovery_total),
        design.field("Image scans", image_total),
        design.field("Saved reports", host_completed + image_reports),
        design.field("Unread notifications", unread),
    ]
    markup = InlineKeyboardMarkup([
        [
            InlineKeyboardButton((_emoji_get('reports.generate', '📄') + " My Reports"), callback_data="user:reports"),
            InlineKeyboardButton((_emoji_get('ui.scan_history_c3cc36', '🗂️') + " Scan History"), callback_data="user:history"),
        ],
        [
            InlineKeyboardButton((_emoji_get('notifications.center', '🔔') + " Notifications"), callback_data="user:notifications"),
            InlineKeyboardButton((_emoji_get('user.import', '📥') + " Import"), callback_data="import:menu"),
        ],
        [InlineKeyboardButton((_emoji_get('user.help', '❓') + " Help & Contact"), callback_data="user:help")],
        back_row(),
        [
            InlineKeyboardButton(("%s Back to Section" % _emoji_get("navigation.back_section", "↩️")), callback_data="user:usermenu"),
            InlineKeyboardButton(("%s Back to Main Dashboard" % _emoji_get("navigation.dashboard", '🏠')), callback_data="user:menu"),
        ],
    ])
    await replace_screen(q, render("\n".join(lines)), markup=markup)


async def show_help(q):
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    contact_user = (Config.CONTACT_USERNAME or "@deizzen").strip() or "@deizzen"
    if not contact_user.startswith("@"):
        contact_user = "@" + contact_user
    telegram_url = "https://t.me/%s" % contact_user.lstrip("@")
    phone_display = getattr(Config, "CONTACT_PHONE", "011 448 9522")
    whatsapp_display = getattr(Config, "CONTACT_WHATSAPP", "011 44895 22")
    whatsapp_username = getattr(Config, "CONTACT_WHATSAPP_USERNAME", "@deizzen001")
    digits = "".join(ch for ch in whatsapp_display if ch.isdigit())
    international = digits
    if digits.startswith("0") and len(digits) >= 10:
        international = "254" + digits[1:]
    whatsapp_url = "https://wa.me/%s" % international
    call_url = "tel:+%s" % international
    lines = [
        category_line((_emoji_get('ui.glyph_black_question_mark_ornament_a7c1b8', '❓')), "Help and Contact"), "",
        design.category((_emoji_get('ui.glyph_left_pointing_magnifying_glass_4019c4', '🔍')), "Host Scanner"),
        design.field("Automatic", "Submit one hostname, URL or IP address"),
        design.field("Custom", "Select one or more scan categories"),
        design.field("Bulk", "Submit multiple hosts; each host keeps its result"),
        design.category((_emoji_get('ui.glyph_right_pointing_magnifying_glass_032312', '🔎')), "Subdomain Discovery"),
        design.field("Input", "A public domain name"),
        design.field("Output", "Verified, priority, limited and rejected candidates"),
        design.category((_emoji_get('ui.glyph_frame_with_picture_91a642', '🖼️')), "Image Scanner"),
        design.field("Input", "Upload a screenshot or send an image"),
        design.field("Output", "OCR targets → Host Scanner / Subdomain Discovery"),
        design.category((_emoji_get('ui.glyph_globe_with_meridians_c21061', '🌐')), "WebSocket Tester"),
        design.field("Command", "/ws <wss://endpoint>"),
        design.category((_emoji_get('ui.glyph_inbox_tray_c7c7f3', '📥')), "Universal Import"),
        design.field("Input", ".txt or .csv file, or pasted values"),
        design.category((_emoji_get('ui.glyph_card_index_dividers_e82c39', '🗂️')), "History, Reports and Account"),
        design.field("History", "/history"),
        design.field("Account", "/account"),
        design.field("Notifications", "/notifications"),
        "",
        design.category((_emoji_get('ui.glyph_telephone_receiver_72215e', '📞')), "Contact the Administrator"),
        design.field("Telegram", "%s · %s" % (contact_user, telegram_url)),
        design.field("WhatsApp", "%s · %s" % (whatsapp_display, whatsapp_username)),
        design.field("Phone", phone_display),
        "",
        design.note("All tools are also available as buttons on the dashboard."),
    ]
    markup = InlineKeyboardMarkup([
        [
            InlineKeyboardButton((_emoji_get('ui.telegram_f52820', '✈️') + " Telegram"), url=telegram_url),
            InlineKeyboardButton((_emoji_get('ui.whatsapp_a30a2d', '💬') + " WhatsApp"), url=whatsapp_url),
        ],
        [InlineKeyboardButton((_emoji_get('ui.call_de578b', '📞') + " Call %s") % phone_display, url=call_url)],
        [
            InlineKeyboardButton(BACK, callback_data="nav:back"),
            InlineKeyboardButton(BACK_SECTION, callback_data="user:usermenu"),
        ],
        [InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")],
    ])
    await replace_screen(q, render("\n".join(lines)), markup=markup)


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
        design.category((_emoji_get('ui.glyph_bar_chart_f63294', '📊')), "Platform Totals"),
        design.field("Total users", users["total"]),
        design.field("Approved", users["approved"]),
        design.field("Pending", users["pending"]),
        design.field("Rejected", users["rejected"]),
        design.field("Blocked", users["blocked"]),
        design.field("Active users", users["active"]),
        design.field("Registry hosts", hosts["c"]),
        design.field("Total scans", scans["c"]),
        "",
        design.category((_emoji_get('ui.glyph_frame_with_picture_91a642', '🖼️')), "Image Scanner"),
        design.field("Total image scans", images["total"]),
        design.field("Completed", images["completed"]),
        design.field("Partial", images["partial"]),
        design.field("Failed", images["failed"]),
        design.field("Cancelled", images["cancelled"]),
        "",
        design.category((_emoji_get('ui.glyph_desktop_computer_716bbe', '🖥️')), "Host Scanner and Discovery"),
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
        lines.append(design.category((_emoji_get('ui.glyph_memo_edc472', '📝')), "Pending Approvals"))
        lines.append(design.note(f"{len(pending)} pending requests awaiting action."))
        if await has_permission(tg_id, "user_management"):
            for r in pending[:4]:
                kb_rows.append([
                    InlineKeyboardButton(f"{_emoji_get('status.approved', '✅')} Approve {r['telegram_id']}", callback_data=f"admin:approve:{r['telegram_id']}"),
                    InlineKeyboardButton(f"{_emoji_get('ui.reject_9ca17c', '❌')} Reject {r['telegram_id']}", callback_data=f"admin:reject:{r['telegram_id']}"),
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
        kb_rows.extend(back_to_admin_menu().inline_keyboard)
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
        lines.append(f"{_emoji_get('ui.ip_hosting_f83377', '🌍')} IP: {r['resolved_ip']} · {_emoji_get('ui.http_https_4f588b', '🌐')} HTTP: {r['http_status']}")
        if r.get("submitted_by") is not None:
            submitter = str(r.get("submitted_by"))
            if r.get("submitted_username"):
                submitter += " (@" + str(r.get("submitted_username")).lstrip("@") + ")"
            lines.append(f"{_emoji_get('user.account', '👤')} Submitted by: {submitter}")
        if r["server_tech"]:
            lines.append(design.note(r["server_tech"]))
    # pagination buttons
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    btns = []
    if page > 1:
        btns.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data=f"admin:registry:page:{page-1}"))
    if page * 8 < total:
        btns.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data=f"admin:registry:page:{page+1}"))
    rows_kb = [btns] if btns else []
    rows_kb.extend(back_to_admin_menu().inline_keyboard)
    text = admin_page("Registry", lines)
    await say(q, text, markup=InlineKeyboardMarkup(rows_kb))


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
        lines.append(design.bullet(
            f"{_emoji_get('ui.glyph_card_index_dividers_e82c39', '🗂️')} {str(r['timestamp'])[:16]} · "
            f"{r['actor_telegram_id']} · {r['action']} {r['target_id'] or ''}"
        ))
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
    lines = [
        design.admin_signature("System Settings")[0], design.ADMIN_RULE,
        design.display("SYSTEM SETTINGS"), "",
        design.note("Safe configuration values. Secret values are not shown."), "",
    ]
    for k, v in s.items():
        lines.append(design.field(str(k), v))
    await replace_screen(
        q, render("\n".join(lines)), markup=back_to_admin_menu(),
    )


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
