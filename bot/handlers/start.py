"""Start command, welcome message and dashboard entry."""
from bot.ui.emoji import get as _emoji_get
import logging
import time
from datetime import datetime, timezone
try:
    from zoneinfo import ZoneInfo
except Exception:  # pragma: no cover
    ZoneInfo = None

from telegram import Update
from telegram.ext import ContextTypes

from security.auth import (
    create_user,
    is_admin,
    is_primary_owner,
    ensure_primary_owner_record,
    ensure_backup_owner_record,
)
from security.audit import log_audit
from security.lockdown import is_lockdown_active
from bot.ui import design
from bot.ui.formatting import render
from config.settings import Config

logger = logging.getLogger(__name__)

# A repeated tap on the entry button must not repeat the welcome message.
_last_welcome = {}
WELCOME_REPEAT_WINDOW = 30


async def system_online_line():
    """Online line shown only when the application is actually ready."""
    try:
        if await is_lockdown_active():
            return (_emoji_get('ui.emergency_lockdown_55dbc7', '🔴') + " EMERGENCY LOCKDOWN")
    except Exception as e:
        logger.error("status check failed: %s", e)
        return (_emoji_get('ui.status_unknown_03691c', '⚪') + " STATUS UNKNOWN")
    try:
        from database.db import get_db
        db = await get_db()
        await db.fetchone("SELECT 1")
    except Exception as e:
        logger.error("readiness check failed: %s", e)
        return (_emoji_get('ui.status_unknown_03691c', '⚪') + " STATUS UNKNOWN")
    return (_emoji_get('ui.deizzen_system_online_1ff06a', '🟢') + " DEIZZEN SYSTEM ONLINE")


def _greeting_for_now():
    tzname = getattr(Config, "TIMEZONE", "UTC") or "UTC"
    try:
        tz = ZoneInfo(tzname) if ZoneInfo is not None else timezone.utc
    except Exception:
        tz = timezone.utc
    hour = datetime.now(tz).hour
    if hour < 12:
        return (_emoji_get('ui.good_morning_f6d1cf', '☀️') + " Good morning")
    if hour < 17:
        return (_emoji_get('ui.good_afternoon_281cb7', '🌤️') + " Good afternoon")
    return (_emoji_get('ui.good_evening_1dfd2c', '🌙') + " Good evening")


async def welcome_text(user):
    name = (getattr(user, "first_name", None) or "").strip()
    if not name:
        name = (getattr(user, "full_name", None) or "").strip()
    if not name:
        name = "there"
    greeting = _greeting_for_now()
    lines = []
    lines.append(await system_online_line())
    lines.append("")
    lines.append(f"{greeting}, {name}!")
    lines.append("")
    lines.append((_emoji_get('ui.welcome_deizzen_hostintel_23b1cb', '⚡') + " Welcome to DEIZZEN HOSTINTEL."))
    lines.append("")
    lines.append((_emoji_get('ui.your_host_intelligence_assistant_ready_15a6c9', '🌐') + " Your host intelligence assistant is ready."))
    lines.append("")
    lines.append("I can investigate hosts, domains and network infrastructure.")
    lines.append("")
    lines.append((_emoji_get('ui.host_domain_scanning_3f71fd', '🔎') + " Host and domain scanning"))
    lines.append((_emoji_get('ui.dns_network_intelligence_d4a817', '🌐') + " DNS and network intelligence"))
    lines.append((_emoji_get('ui.web_security_tls_inspection_a82989', '🛡️') + " Web security and TLS inspection"))
    lines.append((_emoji_get('ui.technology_hosting_detection_13218b', '⚙️') + " Technology and hosting detection"))
    lines.append((_emoji_get('reports.generate', '📄') + " Detailed intelligence reports"))
    lines.append("")
    lines.append(design.OWNER_LINE)
    lines.append(design.DEV_LINE)
    lines.append(design.SIGNATURE)
    return render("\n".join(lines))


def _admin_username_display(admin_username=None):
    if admin_username:
        value = str(admin_username).strip()
        if value and not value.startswith("@"):
            value = "@" + value
        if value:
            return value
    contact = getattr(Config, "CONTACT_USERNAME", "") or ""
    contact = contact.strip()
    if contact and contact != "@YOUR_TELEGRAM_USERNAME":
        return contact
    primary = getattr(Config, "PRIMARY_OWNER_ID", 0)
    if primary:
        return f"ID {primary}"
    return "—"


async def dashboard_identity(tg_id):
    """The visible user identity and personal activity counts."""
    identity = {"telegram_id": tg_id, "username": None, "state": None}
    stats = {"host_scans": 0, "reports": 0, "discoveries": 0, "image_scans": 0}
    if not tg_id:
        return identity, stats
    try:
        from database.db import get_db
        db = await get_db()
        user = await db.fetchone(
            "SELECT telegram_id, username, display_name, state FROM users "
            "WHERE telegram_id=?", (tg_id,),
        )
        if user:
            identity.update(user)

        async def _count(sql, params):
            row = await db.fetchone(sql, params)
            return int((row or {}).get("c") or 0)

        stats["host_scans"] = await _count(
            "SELECT COUNT(*) c FROM scan_jobs WHERE user_telegram_id=? "
            "AND scan_type<>'DISCOVERY'", (tg_id,),
        )
        stats["discoveries"] = await _count(
            "SELECT COUNT(*) c FROM scan_jobs WHERE user_telegram_id=? "
            "AND scan_type='DISCOVERY'", (tg_id,),
        )
        stats["image_scans"] = await _count(
            "SELECT COUNT(*) c FROM image_scans WHERE user_telegram_id=?", (tg_id,),
        )
        stats["reports"] = await _count(
            "SELECT COUNT(*) c FROM scan_jobs WHERE user_telegram_id=? "
            "AND status IN ('COMPLETED','PARTIAL')", (tg_id,),
        ) + await _count(
            "SELECT COUNT(*) c FROM image_scans WHERE user_telegram_id=? "
            "AND status IN ('COMPLETED','PARTIAL')", (tg_id,),
        )
    except Exception as e:
        logger.debug("dashboard identity lookup skipped: %s", e)
    return identity, stats


def _identity_lines(identity, stats):
    lines = []
    if identity:
        username = str(identity.get("username") or "").strip()
        if username and not username.startswith("@"):
            username = "@" + username
        lines.append(design.field("Telegram ID", identity.get("telegram_id") or "-"))
        if username:
            lines.append(design.field("Username", username))
        if identity.get("state"):
            lines.append(design.field("Account state", identity.get("state")))
    if stats:
        lines.append(design.field(
            "Activity", (_emoji_get('ui.scans_discoveries_image_scans_reports_798367', '🖥️') + " %d scans · " + _emoji_get('ui.discoveries_image_scans_reports_f4afc2', '🔎') + " %d discoveries · " + _emoji_get('ui.image_scans_reports_81e982', '🖼️') + " %d image scans · " + _emoji_get('reports.generate', '📄') + " %d reports") % (
                stats.get("host_scans", 0), stats.get("discoveries", 0),
                stats.get("image_scans", 0), stats.get("reports", 0),
            ),
        ))
    return lines


def panel_text(admin, admin_username=None, contact_link=None,
               user_identity=None, stats=None):
    if admin:
        lines = [
            (_emoji_get('brand.admin', '👑') + " ADMIN PANEL · DEIZZEN HOSTINTEL\n" + _emoji_get('ui.admin_control_center_4164e4', '👑') + " ADMIN CONTROL CENTER"),
            design.RULE,
            design.OWNER_LINE,
            design.DEV_LINE,
            design.SIGNATURE,
            (_emoji_get('ui.administrator_access_only_84def4', '🔐') + " Administrator access only."),
            (_emoji_get('ui.all_administrative_actions_recorded_f2d035', '📋') + " All administrative actions are recorded."),
            "",
            (_emoji_get('ui.admin_d07b0b', '👤') + " Admin: ")
            + _admin_username_display(admin_username),
            "",
        ]
        lines.extend(_identity_lines(user_identity, stats))
        if contact_link:
            lines.append((_emoji_get('ui.contact_ec54aa', '📩') + " Contact: ") + contact_link)
        return render("\n".join(lines))
    lines = [
        (_emoji_get('ui.user_panel_deizzen_hostintel_user_781ab7', '👤') + " USER PANEL · DEIZZEN HOSTINTEL · USER ACCESS"),
        design.RULE,
        design.OWNER_LINE,
        design.DEV_LINE,
        "",
        design.note("Choose a tool. Your completed reports stay available."),
        "",
    ]
    lines.extend(_identity_lines(user_identity, stats))
    if user_identity or stats:
        lines.append("")
    if contact_link:
        lines.append((_emoji_get('ui.contact_admin_a6aaf2', '📩') + " Contact Admin → ") + contact_link)
    else:
        lines.append(design.note((_emoji_get('ui.use_send_request_reach_administrator_6795a8', '📝') + " Use Send Request to reach the administrator.")))
    lines.extend(design.footer())
    return render("\n".join(lines))


async def send_dashboard(update_or_message, admin, admin_username=None,
                         approved=False, tg_id=None):
    from bot.handlers.requests import contact_link as contact_url, resolve_admin_contact
    from bot.keyboards.user_kb import main_panel_kb
    if tg_id is None:
        tg_id = getattr(getattr(update_or_message, "chat", None), "id", None)
        if tg_id is None:
            tg_id = getattr(update_or_message, "chat_id", None)
    identity, stats = await dashboard_identity(tg_id)
    if not identity.get("username") and admin_username:
        identity["username"] = admin_username
    contact = await resolve_admin_contact()
    markup = main_panel_kb(admin, approved=approved)
    return await update_or_message.reply_text(
        panel_text(
            admin, admin_username=admin_username,
            contact_link=contact_url(contact["username"]),
            user_identity=identity, stats=stats,
        ),
        reply_markup=markup, parse_mode="HTML",
    )


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    tg_id = user.id
    # A fresh /start cancels any half-armed input screen, so a later ordinary
    # message is not treated as a scan or discovery target.
    if context is not None and getattr(context, "user_data", None) is not None:
        from bot.handlers.callbacks import ADMIN_TEXT_PROMPT_KEYS
        for key in (
            "scan_mode", "scan_cats", "discovery_mode", "image_mode",
            "import_mode", "ws_mode", "v3_flow", "v3_search_reports",
            "nav_stacks", "nav_panel",
        ) + ADMIN_TEXT_PROMPT_KEYS:
            context.user_data.pop(key, None)
    await ensure_primary_owner_record()
    await ensure_backup_owner_record()
    u = await create_user(tg_id, username=user.username, display_name=user.full_name)
    state = u["state"] if u else "PENDING"
    if is_primary_owner(tg_id):
        from security.auth import set_user_state
        if state != "APPROVED":
            await set_user_state(tg_id, "APPROVED", actor_id=tg_id, reason="primary owner")
        state = "APPROVED"
    if state == "PENDING":
        try:
            await notify_admins_new_registration(context, tg_id, user.username, user.full_name)
        except Exception as e:
            logger.error("notify admins failed: %s", e)
        status_line = await system_online_line()
        await update.message.reply_text(
            f"{status_line}\n\n"
            + (_emoji_get('ui.your_access_request_has_been_73d4f2', '💙') + " Your access request has been received!\n\n")
            + "📩 Our administrator will review your request shortly.\n\n"
            + (_emoji_get('ui.thank_you_your_patience_you_2a7e15', '⏳') + " Thank you for your patience. You'll be notified when access is approved.\n\n")
            + "📝 Your registration has been submitted and is pending approval.\n"
            + f"📩 Contact: {Config.CONTACT_USERNAME}"
        )
        await log_audit(tg_id, "registration_submitted", "user", tg_id)
        return
    if state in ("REJECTED", "SUSPENDED", "BLOCKED", "REVOKED"):
        await update.message.reply_text(
            (_emoji_get('ui.your_access_has_been_restricted_ddf2d0', '🚫') + " Your access has been restricted.\n")
            + f"{_emoji_get('ui.contact_8bff57', '📩')} Contact: {Config.CONTACT_USERNAME}"
        )
        return

    admin = await is_admin(tg_id)
    now = time.time()
    last = _last_welcome.get(tg_id, 0)
    if now - last > WELCOME_REPEAT_WINDOW:
        _last_welcome[tg_id] = now
        text = await welcome_text(user)
        chat_id = getattr(getattr(update, "effective_chat", None), "id", None)
        logger.info("start: greeting tg_id=%s chat=%s", tg_id, chat_id)
        try:
            await update.message.reply_text(text, parse_mode="HTML")
        except Exception as e:
            logger.error("welcome send failed: %s", e)
            await update.message.reply_text(text.replace("<b>", "").replace("</b>", "").replace("<i>", "").replace("</i>", "").replace("<code>", "").replace("</code>", "").replace("&amp;", "&"))
    logger.info("start: dashboard tg_id=%s admin=%s", tg_id, admin)
    await send_dashboard(update.message, admin, admin_username=user.username, approved=(state == "APPROVED" and not admin), tg_id=tg_id)


async def notify_admins_new_registration(context, tg_id, username, full_name):
    from database.db import get_db
    db = await get_db()
    admins = await db.fetchall("SELECT telegram_id FROM administrators WHERE active=1")
    ids = set([a["telegram_id"] for a in admins])
    ids.add(Config.PRIMARY_OWNER_ID)
    for aid in ids:
        # Store first (history + dedupe: one pending alert per applicant),
        # then deliver. A delivery failure never blocks or reverses the
        # registration, and the stored row keeps the request visible.
        try:
            from notifications.centre import add
            from notifications.notification_queue import enqueue_notification
            await add(aid, "USER_REQUESTS", "request_received", subject="New registration request", detail=f"{tg_id} @{username or '-'} {full_name or ''}".strip(), dedupe_key=f"registration:{tg_id}:PENDING")
        except Exception as e:
            logger.error("notify admins: store failed for %s: %s", aid, e)
        try:
            await enqueue_notification(
                aid,
                "NEW_REGISTRATION",
                {"text": (
                    (_emoji_get('ui.new_registration_request_n_7d3008', '📝') + " New registration request\n")
                    + f"{_emoji_get('ui.telegram_id_8d2c6e', '🆔')} Telegram ID: {tg_id}\n"
                    + f"{_emoji_get('ui.username_6aab34', '👤')} Username: @{username}\n"
                    + f"{_emoji_get('ui.name_b36a79', '🏷️')} Name: {full_name}\n"
                    + (_emoji_get('status.approved', '✅') + " Use the admin panel to approve or reject.")
                ), "target": str(aid)},
                notification_id=f"registration:{aid}:PENDING",
            )
        except Exception as e:
            logger.warning("notify admins: delivery failed for %s: %s", aid, e)


async def cancel_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Cancel any armed input flow and return to the main menu."""
    if context is not None and getattr(context, "user_data", None) is not None:
        from bot.menu_v3.common import clear_input_state
        clear_input_state(context)
        context.user_data.pop("v3_nav", None)
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    await update.message.reply_text(
        "🛑 Cancelled.",
        reply_markup=InlineKeyboardMarkup(
            [[InlineKeyboardButton("🏠 Main Menu", callback_data="v3:menu")]]),
        parse_mode="HTML",
    )
