"""Plain-text router: text typed after choosing a scan mode becomes a scan target."""
import logging

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import ContextTypes

from bot.handlers.commands import scan_targets
from bot.ui import design
from bot.ui.formatting import render
from bot.keyboards.user_kb import MAIN_DASHBOARD

logger = logging.getLogger(__name__)


def _menu_button():
    return InlineKeyboardMarkup(
        [[InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")]]
    )


async def text_router(update: Update, context: ContextTypes.DEFAULT_TYPE):
    text = (update.message.text or "").strip()
    if not text:
        return

    if context.user_data.get("import_mode"):
        from bot.handlers.import_ops import import_text_handler
        if await import_text_handler(update, context, text):
            return

    if context.user_data.get("image_mode"):
        # An upload prompt is for an image, not a hostname.  Clear the mode so
        # ordinary text cannot silently start a different workflow.
        context.user_data.pop("image_mode", None)
        lines = [
            design.category("🖼️", "Image Scanner"), "",
            design.note("Send a screenshot as a photo or image document."),
            design.note("Use Image Scanner → Upload Image to open the prompt again."),
        ]
        await update.message.reply_text(
            render("\n".join(lines)), parse_mode="HTML", reply_markup=_menu_button(),
        )
        return

    if context.user_data.get("discovery_mode"):
        context.user_data.pop("discovery_mode", None)
        from bot.handlers.discover_ops import run_discovery
        logger.info("discovery input from %s", update.effective_user.id)
        await run_discovery(update, context, text)
        return

    if not context.user_data.get("scan_mode"):
        lines = [
            design.category(design.GLYPH["scan"], "Host Scanner"), "",
            design.note("Open Host Scanner and choose a scan mode first."),
            design.note("🔎 Then send a domain, hostname, URL or IP address."),
            design.field("Example", "example.com"),
        ]
        await update.message.reply_text(
            render("\n".join(lines)),
            parse_mode="HTML",
            reply_markup=_menu_button(),
        )
        return

    targets = [ln.strip() for ln in text.splitlines() if ln.strip()]
    # One typed target runs one scan; the next message goes back to the menu hint.
    context.user_data.pop("scan_mode", None)
    logger.info("text scan from %s: %s", update.effective_user.id, targets)
    await scan_targets(update, context, targets)
