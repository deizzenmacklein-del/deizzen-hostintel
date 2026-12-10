"""Start command, welcome message and dashboard entry."""
import logging
import time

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
from bot.keyboards.user_kb import user_main_menu
from bot.keyboards.admin_kb import admin_main_menu
from bot.ui import design
from bot.ui.formatting import render
from config.settings import Config

logger = logging.getLogger(__name__)

# A repeated tap on the entry button must not repeat the welcome message.
_last_welcome = {}
WELCOME_REPEAT_WINDOW = 30


async def system_status_line():
    """Real operational status, never an invented one."""
    try:
        if await is_lockdown_active():
            return "🔴 EMERGENCY LOCKDOWN"
    except Exception as e:
        logger.error("status check failed: %s", e)
        return "⚪ STATUS UNKNOWN"
    return "🟢 OPERATIONAL"


async def welcome_text(user):
    name = (getattr(user, "first_name", None) or user.full_name or "there").strip()
    status = await system_status_line()
    admin_id = Config.CONTACT_USERNAME or Config.PRIMARY_OWNER_ID
    if admin_id and not str(admin_id).startswith("@"):
        admin_id = f"ID {admin_id}"
    lines = design.signature("Intelligence Terminal")
    lines.append("")
    lines.append(f"👋 Welcome, {name}.")
    lines.append(design.note("Host and network intelligence, at your command."))
    lines.append("")
    lines.append(design.category("👨‍💻", "Developed By"))
    lines.append(design.field("Team", "DEIZZEN"))
    lines.append(design.field("Signature", "DEIZZEN 001"))
    lines.append("")
    lines.append(design.category("⚙️", "Platform Status"))
    lines.append(design.field("System status", status))
    lines.append(design.field("Administrator", admin_id))
    lines.append("")
    lines.append(design.category("🧰", "Intelligence Tools"))
    lines.append(design.bullet("🔍 Host Intelligence and Scanning"))
    lines.append(design.bullet("🛰️ SNI and TLS Analysis"))
    lines.append(design.bullet("🌐 WebSocket Testing"))
    lines.append(design.bullet("🧭 Host Discovery"))
    lines.append(design.bullet("📊 Structured Technical Reports"))
    lines.append("")
    lines.append(design.note(design.SIGNATURE))
    return render("\n".join(lines))


def panel_text(admin):
    title = "Admin Control Panel" if admin else "User Panel"
    lines = design.admin_signature(title) if admin else [
        "👥 DEIZZEN HOSTINTEL · USER ACCESS",
        design.RULE,
        design.display("USER PANEL"),
    ]
    lines.append("")
    lines.append(design.note(
        "Authorized operators only. Every action is audited." if admin
        else "Choose a tool. Your completed reports stay available."
    ))
    return render("\n".join(lines))


async def send_dashboard(update_or_message, admin):
    markup = admin_main_menu() if admin else user_main_menu()
    return await update_or_message.reply_text(
        panel_text(admin), reply_markup=markup, parse_mode="HTML"
    )


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    tg_id = user.id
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
        await update.message.reply_text(
            "Your registration has been submitted and is pending approval.\n"
            "You will be notified once an administrator reviews your request.\n"
            f"Contact: {Config.CONTACT_USERNAME}"
        )
        await log_audit(tg_id, "registration_submitted", "user", tg_id)
        return
    if state in ("REJECTED", "SUSPENDED", "BLOCKED", "REVOKED"):
        await update.message.reply_text(
            "Your access has been restricted.\n"
            f"Contact: {Config.CONTACT_USERNAME}"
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
    await send_dashboard(update.message, admin)


async def notify_admins_new_registration(context, tg_id, username, full_name):
    from database.db import get_db
    db = await get_db()
    admins = await db.fetchall("SELECT telegram_id FROM administrators WHERE active=1")
    ids = set([a["telegram_id"] for a in admins])
    ids.add(Config.PRIMARY_OWNER_ID)
    for aid in ids:
        try:
            await context.bot.send_message(
                chat_id=aid,
                text=f"New registration request:\nTelegram ID: {tg_id}\nUsername: @{username}\nName: {full_name}\nUse admin panel to approve/reject.",
            )
        except Exception:
            pass
