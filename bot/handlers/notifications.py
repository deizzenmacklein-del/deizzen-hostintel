"""Notifications Centre command and category pages."""
import logging

from telegram import Update
from telegram.ext import ContextTypes

from bot.middleware.auth_middleware import check_user_access
from bot.ui import design
from bot.ui.formatting import render
from bot.ui.notifications_view import centre_lines, category_lines, category_buttons
from bot.ui.replies import denied
from notifications import centre

logger = logging.getLogger(__name__)


async def _show(bot, chat_id, text, markup=None, edit_message=None):
    if edit_message is not None:
        try:
            return await edit_message.edit_text(text, reply_markup=markup, parse_mode="HTML")
        except Exception:
            pass
    return await bot.send_message(chat_id=chat_id, text=text, reply_markup=markup, parse_mode="HTML")


async def notifications_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Open the Notifications Centre."""
    tg_id = update.effective_user.id
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, "Access not allowed: %s" % reason)
        return
    counts = await centre.unread_counts(tg_id)
    text = render("\n".join(centre_lines(counts)))
    await update.message.reply_text(
        text, parse_mode="HTML", reply_markup=category_buttons(with_nav=True),
    )


async def notifications_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle the centre buttons: one category, or the whole centre."""
    q = update.callback_query
    tg_id = q.from_user.id
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await q.answer("Access not allowed.", show_alert=True)
        return
    from bot.handlers.callbacks import _apply_navigation
    _apply_navigation(q.data, context.user_data)
    payload = q.data.split(":", 1)[1] if ":" in q.data else "MENU"
    await q.answer()
    if payload == "MENU":
        counts = await centre.unread_counts(tg_id)
        await _show(context.bot, q.message.chat_id, render("\n".join(centre_lines(counts))), category_buttons(with_nav=True), q.message)
        return
    if payload not in centre.CATEGORIES:
        await _show(
            context.bot, q.message.chat_id,
            render("\n".join([design.warning("Unknown notification category.")])),
            category_buttons(with_nav=True), q.message,
        )
        return
    rows = await centre.list_for(tg_id, payload, limit=20)
    counts = await centre.unread_counts(tg_id)
    text = render("\n".join(category_lines(payload, rows, unread=counts.get(payload, 0))))
    await _show(context.bot, q.message.chat_id, text, category_buttons(with_nav=True), q.message)
    # Opening a category marks it read, so the unread count stays honest.
    await centre.mark_read(tg_id, payload)
