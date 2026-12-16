"""User administration commands."""
from bot.ui.emoji import get as _emoji_get
import logging
from bot.ui import design
from bot.ui.replies import denied, done, usage
from bot.keyboards.admin_kb import back_to_admin_menu
from config.settings import Config
from security.auth import has_permission, is_admin
from telegram import Update
from telegram.ext import ContextTypes
from notifications.centre import add
from notifications.notification_queue import enqueue_notification

logger = logging.getLogger(__name__)


async def admin_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    from bot.keyboards.admin_kb import admin_main_menu
    await update.message.reply_text(
        (_emoji_get('ui.admin_control_center_n_6d776c', '👑') + " ADMIN CONTROL CENTER\n") + design.RULE + "\n" + design.OWNER_LINE + "\n" + design.DEV_LINE + "\n" + design.SIGNATURE,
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
    from security.auth import set_user_state, get_user_state
    before = await get_user_state(target)
    if before is None:
        await denied(update, "No account with that Telegram ID.", title="User Not Found")
        return
    if before != "PENDING":
        await denied(update, f"This account is not pending (state: {before}).", title="Already Decided")
        return
    await set_user_state(target, "APPROVED", actor_id=tg_id, reason="approved by admin")
    saved = await get_user_state(target)
    if saved != "APPROVED":
        logger.error("approve: saved state %s != APPROVED for %s", saved, target)
    try:
        await add(target, "USER_REQUESTS", "request_answered", subject="Registration approved", detail="Your access is now approved. Use /start to open the dashboard.", dedupe_key=f"approval:{target}:APPROVED")
    except Exception as e:
        logger.error("approve: store notification failed: %s", e)
    await done(update, "User Approved", [design.field("Telegram ID", target)],
               markup=back_to_admin_menu())
    try:
        await enqueue_notification(target, "APPROVAL", {"text": "Your registration has been approved. Use /start to access the dashboard.", "target": str(target)}, notification_id=f"approval:{target}:APPROVED")
    except Exception as e:
        logger.warning("approve: enqueue failed for %s: %s", target, e)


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
    from security.auth import set_user_state, get_user_state
    before = await get_user_state(target)
    if before is None:
        await denied(update, "No account with that Telegram ID.", title="User Not Found")
        return
    if before != "PENDING":
        await denied(update, f"This account is not pending (state: {before}).", title="Already Decided")
        return
    await set_user_state(target, "REJECTED", actor_id=tg_id, reason=reason)
    saved = await get_user_state(target)
    if saved != "REJECTED":
        logger.error("reject: saved state %s != REJECTED for %s", saved, target)
    try:
        await add(target, "USER_REQUESTS", "request_answered", subject="Registration rejected", detail=reason, dedupe_key=f"approval:{target}:REJECTED")
    except Exception as e:
        logger.error("reject: store notification failed: %s", e)
    await done(update, "User Rejected", [design.field("Telegram ID", target), design.field("Reason", reason)],
               markup=back_to_admin_menu())
    try:
        await enqueue_notification(target, "REJECTION", {"text": f"Your registration was rejected. {reason}.", "target": str(target)}, notification_id=f"approval:{target}:REJECTED")
    except Exception as e:
        logger.warning("reject: enqueue failed for %s: %s", target, e)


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
    from security.auth import set_user_state, get_user_state
    await set_user_state(target, "BLOCKED", actor_id=tg_id, reason=reason)
    saved = await get_user_state(target)
    if saved != "BLOCKED":
        logger.error("block: saved state %s != BLOCKED for %s", saved, target)
    try:
        await add(target, "USER_REQUESTS", "request_answered", subject="Access blocked", detail=reason, dedupe_key=f"access:{target}:BLOCKED")
    except Exception as e:
        logger.error("block: store notification failed: %s", e)
    await done(update, "User Blocked", [design.field("Telegram ID", target), design.field("Reason", reason)],
               markup=back_to_admin_menu())
    try:
        await enqueue_notification(target, "ACCESS_BLOCKED", {"text": f"Your access has been blocked. {reason}.", "target": str(target)}, notification_id=f"access:{target}:BLOCKED")
    except Exception as e:
        logger.warning("block: enqueue failed for %s: %s", target, e)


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
    from security.auth import set_user_state, get_user_state
    await set_user_state(target, "SUSPENDED", actor_id=tg_id, reason=reason)
    saved = await get_user_state(target)
    if saved != "SUSPENDED":
        logger.error("suspend: saved state %s != SUSPENDED for %s", saved, target)
    try:
        await add(target, "USER_REQUESTS", "request_answered", subject="Access suspended", detail=reason, dedupe_key=f"access:{target}:SUSPENDED")
    except Exception as e:
        logger.error("suspend: store notification failed: %s", e)
    await done(update, "User Suspended", [design.field("Telegram ID", target), design.field("Reason", reason)],
               markup=back_to_admin_menu())
    try:
        await enqueue_notification(target, "ACCESS_SUSPENDED", {"text": f"Your access has been suspended. {reason}.", "target": str(target)}, notification_id=f"access:{target}:SUSPENDED")
    except Exception as e:
        logger.warning("suspend: enqueue failed for %s: %s", target, e)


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
    from security.auth import set_user_state, get_user_state
    await set_user_state(target, "APPROVED", actor_id=tg_id, reason="restored")
    saved = await get_user_state(target)
    if saved != "APPROVED":
        logger.error("restore: saved state %s != APPROVED for %s", saved, target)
    try:
        await add(target, "USER_REQUESTS", "request_answered", subject="Access restored", detail="Your access has been restored.", dedupe_key=f"access:{target}:RESTORED")
    except Exception as e:
        logger.error("restore: store notification failed: %s", e)
    await done(update, "User Restored", [design.field("Telegram ID", target)],
               markup=back_to_admin_menu())
    try:
        await enqueue_notification(target, "ACCESS_RESTORED", {"text": "Your access has been restored. Use /start to access the dashboard.", "target": str(target)}, notification_id=f"access:{target}:RESTORED")
    except Exception as e:
        logger.warning("restore: enqueue failed for %s: %s", target, e)
