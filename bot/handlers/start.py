"""Start command, welcome message and dashboard entry."""
from bot.ui.emoji import get as _emoji_get
import html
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
    lines.append(f"{greeting}, {name}! 🚀")
    lines.append("━━━━━━━━━━━━━━━━")
    lines.append("Great to have you on DEIZZEN HOSTINTEL.")
    lines.append("")
    lines.append("Here’s what I can do:")
    lines.append("🖼️ Read hosts and domains from images")
    lines.append("🔎 Scan hosts and domains")
    lines.append("🌐 Trace DNS and networks")
    lines.append("🛡️ Check web security and TLS")
    lines.append("⚙️ Detect technology and hosting")
    lines.append("📄 Create detailed reports")
    lines.append("")
    lines.append((_emoji_get('ui.deizzen_system_online_1ff06a', '🟢') + " System online"))
    lines.append("👑 Built by Deizzen · Team Deizzen")
    lines.append("📩 Support: @deizzen")
    lines.append("🔗 https://t.me/deizzen")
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
        lines.append("🔗 https://t.me/deizzen")
        return render("\n".join(lines))
    lines = [
        (_emoji_get('ui.user_panel_deizzen_hostintel_user_781ab7', '👤') + " USER PANEL · DEIZZEN HOSTINTEL · USER ACCESS"),
        design.RULE,
        design.OWNER_LINE,
        design.DEV_LINE,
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
        from telegram import InlineKeyboardButton, InlineKeyboardMarkup
        await update.message.reply_text(
            "✅ REQUEST RECEIVED\n"
            "━━━━━━━━━━━━━━━━\n"
            "Hello %s, and thank you for choosing\n"
            "DEIZZEN HOSTINTEL.\n\n"
            "Your access request is now with our\n"
            "administrator for review.\n\n"
            "📋 Status: Awaiting approval\n"
            "🔔 We’ll notify you here as soon as\n"
            "   your access is ready.\n\n"
            "If the review takes longer than expected,\n"
            "you’re welcome to contact the administrator.\n"
            "We’ll be glad to assist you.\n\n"
            "👤 @deizzen\n"
            "🔗 https://t.me/deizzen\n\n"
            "We look forward to having you on board. 🤝\n"
<<<<<<< HEAD
            "⚡ Powered by DEIZZEN 001" % (html.escape(user.full_name or user.username or "there"),),
            reply_markup=InlineKeyboardMarkup(
                [[InlineKeyboardButton("💬 Contact Admin", url="https://t.me/deizzen")]]),
            parse_mode="HTML",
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
            from telegram import InlineKeyboardButton, InlineKeyboardMarkup
            from datetime import datetime
            await enqueue_notification(
                aid,
                "NEW_REGISTRATION",
                {"text": (
                    "📝 New registration request\n"
                    + f"🆔 Telegram ID: {tg_id}\n"
                    + f"👤 Username: @{username or '-'}\n"
                    + f"🏷️ Name: {full_name or '-'}\n"
                    + f"🕐 Time: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC\n"
                    + "✅ Use the buttons below to approve or reject."
                ),
                 "reply_markup": InlineKeyboardMarkup([
<<<<<<< HEAD
                    [InlineKeyboardButton("👍 Approve", callback_data=f"v3:admin:uconf:approve:{tg_id}"),
=======
                    [InlineKeyboardButton("✅ Approve", callback_data=f"v3:admin:uconf:approve:{tg_id}"),
>>>>>>> ae3e4d5 (Phase 2: admin access request alerts, users screen counts, user card, last activity, pending message)
                     InlineKeyboardButton("👎 Reject", callback_data=f"v3:admin:uconf:reject:{tg_id}")],
                    [InlineKeyboardButton("👤 View User", callback_data=f"v3:admin:user:{tg_id}")],
                 ]),
                 "target": str(aid)},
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
