"""User requests: a user asks the administrator for something, inside the bot.

The button opens one short conversation.  The text the user types is sent to
the administrator exactly as written, together with the sender's Telegram ID
and username.  The user is told the truth about what happened.
"""
import logging

from telegram import Update
from telegram.ext import (
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    ConversationHandler,
    MessageHandler,
    filters,
)

from bot.keyboards.user_kb import back_to_user_menu
from bot.ui import design
from bot.ui.formatting import render
from config.settings import Config
from database.db import get_db
from notifications.centre import notify_user_request

logger = logging.getLogger(__name__)

ASKING = 1
MAX_REQUEST = 3500


def configured_contact_username():
    """The configured administrator handle, or None when no real handle is set.

    One configuration source (Config.CONTACT_USERNAME) owns the public profile
    link, so every panel and button opens the same administrator account.
    """
    raw = str(getattr(Config, "CONTACT_USERNAME", "") or "").strip().lstrip("@")
    if not raw or raw.upper() == "YOUR_TELEGRAM_USERNAME":
        return None
    return raw


async def resolve_admin_contact():
    """The administrator a user should write to.

    The configured contact handle owns the profile link.  The delivery
    destination is the primary owner, or the first active administrator.
    A configured handle is used even when the database has no username.
    """
    db = await get_db()
    primary = getattr(Config, "PRIMARY_OWNER_ID", 0)
    configured = configured_contact_username()
    if configured:
        if primary:
            return {"telegram_id": primary, "username": configured}
        rows = await db.fetchall(
            "SELECT telegram_id FROM administrators WHERE active=1 ORDER BY id ASC"
        )
        if rows:
            return {"telegram_id": rows[0]["telegram_id"], "username": configured}
        return {"telegram_id": None, "username": configured}
    if primary:
        row = await db.fetchone("SELECT username FROM users WHERE telegram_id=?", (primary,))
        if row and row["username"]:
            return {"telegram_id": primary, "username": str(row["username"]).lstrip("@")}
    rows = await db.fetchall(
        "SELECT a.telegram_id AS telegram_id, u.username AS username "
        "FROM administrators a LEFT JOIN users u ON u.telegram_id = a.telegram_id "
        "WHERE a.active=1 ORDER BY a.id ASC"
    )
    for row in rows:
        if row["username"]:
            return {"telegram_id": row["telegram_id"], "username": str(row["username"]).lstrip("@")}
    for row in rows:
        if row["telegram_id"]:
            return {"telegram_id": row["telegram_id"], "username": None}
    if primary:
        return {"telegram_id": primary, "username": None}
    return {"telegram_id": None, "username": None}


def contact_link(username):
    """A working Telegram profile link, or None when there is no username."""
    name = str(username or "").strip().lstrip("@")
    if not name:
        return None
    return f"https://t.me/{name}"


async def start_request(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    await q.answer()
    lines = [
        design.category("📝", "Send a Request"),
        "",
        design.note("Type your message. It goes to the administrator as you write it."),
        design.note("Send /cancel to stop without sending."),
    ]
    await q.message.reply_text(
        render("\n".join(lines)), parse_mode="HTML",
        reply_markup=back_to_user_menu(),
    )
    return ASKING


async def receive_request(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    text = (update.message.text or "").strip()[:MAX_REQUEST]
    if not text:
        await update.message.reply_text("📝 Please type your request as one message.")
        return ASKING
    contact = await resolve_admin_contact()
    sent = False
    if contact["telegram_id"]:
        reply_to = ("@" + contact["username"]) if contact["username"] else f"ID {contact['telegram_id']}"
        body = (
            "📝 New user request\n"
            f"🆔 Telegram ID: {user.id}\n"
            f"👤 Username: @{user.username or '-'}\n"
            f"📩 Reply to: {reply_to}\n\n"
            f"{text}"
        )
        try:
            await context.bot.send_message(chat_id=contact["telegram_id"], text=body)
            sent = True
        except Exception as e:
            logger.error("request delivery failed: %s", e)
    if sent:
        title, mark, note = "Request Sent", "✅", "The administrator has your message."
        try:
            await notify_user_request(user.id, "Request sent", text[:80])
        except Exception:
            logger.error("request notification failed")
    else:
        title, mark, note = "Request Not Sent", "⚠️", "The message did not reach the administrator. Try again later."
    await update.message.reply_text(
        render("\n".join([design.category(mark, title), "", design.note(note)])),
        parse_mode="HTML", reply_markup=back_to_user_menu(),
    )
    return ConversationHandler.END


async def cancel_request(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "🛑 Request cancelled. Nothing was sent.", reply_markup=back_to_user_menu(),
    )
    return ConversationHandler.END


async def _navigation_escape(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Let navigation leave this prompt without sending a request."""
    from bot.handlers.callbacks import callback_router
    await callback_router(update, context)
    return ConversationHandler.END


request_conversation = ConversationHandler(
    entry_points=[CallbackQueryHandler(start_request, pattern=r"^request:send$")],
    states={ASKING: [MessageHandler(filters.TEXT & ~filters.COMMAND, receive_request)]},
    fallbacks=[
        CommandHandler("cancel", cancel_request),
        CallbackQueryHandler(
            _navigation_escape,
            pattern=r"^(nav:back|user:menu|user:usermenu|user:host_scanner|request:send)$",
        ),
    ],
)
