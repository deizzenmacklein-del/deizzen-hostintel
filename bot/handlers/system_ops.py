"""System administration commands."""
import logging
from bot.ui import design
from bot.ui.replies import denied, done, failed, reply, usage
from bot.keyboards.admin_kb import back_to_admin_menu
from bot.keyboards.user_kb import back_to_user_menu
from security.auth import has_permission, is_admin
from telegram import Update
from telegram.ext import ContextTypes


logger = logging.getLogger(__name__)


async def backup_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "system_operations"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    from backup.backup_manager import create_backup
    ok, fname, err = await create_backup()
    if ok:
        await done(update, "Backup Created", [design.field("File", fname)],
                   markup=back_to_admin_menu())
    else:
        await failed(update, "Backup Failed", err)

async def appoint_admin_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "system_operations"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    if not context.args:
        await usage(update, "/appoint_admin <telegram_id> <permissions>")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await usage(update, "A numeric Telegram ID is required.")
        return
    perms = context.args[1].split(",") if len(context.args) > 1 else []
    perms = [p.strip() for p in perms if p.strip()]
    from security.auth import appoint_admin
    ok, msg = await appoint_admin(target, perms, tg_id)
    await reply(update, "Administrator Appointed", [design.note(msg)],
                emoji=design.GLYPH["user"], markup=back_to_admin_menu())

async def remove_admin_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "system_operations"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    if not context.args:
        await usage(update, "/remove_admin <telegram_id>")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await usage(update, "A numeric Telegram ID is required.")
        return
    from security.auth import remove_admin
    ok, msg = await remove_admin(target, tg_id)
    await reply(update, "Administrator Removed", [design.note(msg)],
                emoji=design.GLYPH["user"], markup=back_to_admin_menu())

async def lockdown_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "system_operations"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    reason = " ".join(context.args) if context.args else "manual lockdown"
    from security.lockdown import activate_lockdown
    ok, msg = await activate_lockdown(tg_id, reason=reason, auto=False)
    await reply(update, "Emergency Lockdown", [design.note(msg)],
                emoji=design.GLYPH["security"], markup=back_to_admin_menu())

async def unlock_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "system_operations"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    from security.lockdown import release_lockdown
    ok, msg = await release_lockdown(tg_id)
    await reply(update, "Lockdown Released", [design.note(msg)],
                emoji=design.GLYPH["security"], markup=back_to_admin_menu())

async def recover_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not context.args:
        await usage(update, "/recover <recovery_code>")
        return
    code = " ".join(context.args)
    from security.recovery import perform_recovery
    from telegram import Bot
    bot = update.get_bot()
    ok, msg = await perform_recovery(tg_id, code, bot=bot)
    await reply(update, "Recovery", [design.note(msg)],
                emoji=design.GLYPH["security"], markup=back_to_user_menu())
