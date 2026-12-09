"""Start command and registration handler."""
import logging
from telegram import Update
from telegram.ext import ContextTypes
from security.auth import create_user, get_user_state, is_admin, is_primary_owner, ensure_primary_owner_record, ensure_backup_owner_record
from security.audit import log_audit
from bot.keyboards.user_kb import user_main_menu
from bot.keyboards.admin_kb import admin_main_menu
from config.settings import Config

logger = logging.getLogger(__name__)


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    tg_id = user.id
    await ensure_primary_owner_record()
    await ensure_backup_owner_record()
    u = await create_user(tg_id, username=user.username, display_name=user.full_name)
    state = u["state"] if u else "PENDING"
    # owner auto-approve? No, approval-based. But primary owner gets approved automatically.
    if is_primary_owner(tg_id):
        from security.auth import set_user_state
        if state != "APPROVED":
            await set_user_state(tg_id, "APPROVED", actor_id=tg_id, reason="primary owner")
        state = "APPROVED"
    if state == "PENDING":
        # notify admins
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
    # Approved
    text = "Welcome to DEIZZEN HOSTINTEL.\nChoose an option:"
    if await is_admin(tg_id):
        await update.message.reply_text(text, reply_markup=admin_main_menu())
    else:
        await update.message.reply_text(text, reply_markup=user_main_menu())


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
