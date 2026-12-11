"""User administration commands."""
import logging
from bot.ui import design
from bot.ui.replies import denied, done, usage
from config.settings import Config
from security.auth import has_permission, is_admin
from telegram import Update
from telegram.ext import ContextTypes


logger = logging.getLogger(__name__)


async def admin_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    from bot.keyboards.admin_kb import admin_main_menu
    await update.message.reply_text(
        "⚡ DEIZZEN CONTROL CENTER\n" + design.RULE + "\n" + design.OWNER_LINE + "\n" + design.DEV_LINE + "\n" + design.SIGNATURE,
        reply_markup=admin_main_menu(),
    )

async def approve_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "user_management"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    if not context.args:
        await usage(update, "/approve <telegram_id>")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await usage(update, "A numeric Telegram ID is required.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await denied(update, "The primary owner cannot be modified.", title="Protected Account")
        return
    from security.auth import set_user_state
    await set_user_state(target, "APPROVED", actor_id=tg_id, reason="approved by admin")
    await done(update, "User Approved", [design.field("Telegram ID", target)])
    try:
        await context.bot.send_message(chat_id=target, text="Your registration has been approved. Use /start to access the dashboard.")
    except Exception:
        pass

async def reject_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "user_management"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    if not context.args:
        await usage(update, "/reject <telegram_id> [reason]")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await usage(update, "A numeric Telegram ID is required.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await denied(update, "The primary owner cannot be modified.", title="Protected Account")
        return
    reason = " ".join(context.args[1:]) if len(context.args) > 1 else "rejected"
    from security.auth import set_user_state
    await set_user_state(target, "REJECTED", actor_id=tg_id, reason=reason)
    await done(update, "User Rejected", [design.field("Telegram ID", target), design.field("Reason", reason)])
    try:
        await context.bot.send_message(chat_id=target, text=f"Your registration was rejected. Contact admin.")
    except Exception:
        pass

async def block_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "user_management"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    if not context.args:
        await usage(update, "/block <telegram_id> [reason]")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await usage(update, "A numeric Telegram ID is required.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await denied(update, "The primary owner cannot be modified.", title="Protected Account")
        return
    reason = " ".join(context.args[1:]) if len(context.args) > 1 else "blocked"
    from security.auth import set_user_state
    await set_user_state(target, "BLOCKED", actor_id=tg_id, reason=reason)
    await done(update, "User Blocked", [design.field("Telegram ID", target), design.field("Reason", reason)])

async def suspend_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "user_management"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    if not context.args:
        await usage(update, "/suspend <telegram_id> [reason]")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await usage(update, "A numeric Telegram ID is required.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await denied(update, "The primary owner cannot be modified.", title="Protected Account")
        return
    reason = " ".join(context.args[1:]) if len(context.args) > 1 else "suspended"
    from security.auth import set_user_state
    await set_user_state(target, "SUSPENDED", actor_id=tg_id, reason=reason)
    await done(update, "User Suspended", [design.field("Telegram ID", target), design.field("Reason", reason)])

async def restore_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "user_management"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    if not context.args:
        await usage(update, "/restore <telegram_id>")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await usage(update, "A numeric Telegram ID is required.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await denied(update, "The primary owner cannot be modified.", title="Protected Account")
        return
    from security.auth import set_user_state
    await set_user_state(target, "APPROVED", actor_id=tg_id, reason="restored")
    await done(update, "User Restored", [design.field("Telegram ID", target)])
