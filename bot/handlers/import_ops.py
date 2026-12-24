"""Import command and document entry.  The old import screens were deleted.

Menu v3 owns the Import screens, preview, confirmation and result flow.
"""
from telegram import Update
from telegram.ext import ContextTypes


async def import_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    from bot.menu_v3.router import open_screen
    await open_screen(update.effective_message, context, tg_id, "v3:import")


async def import_message_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Delegate a document to the menu v3 input handler while a flow is armed."""
    from bot.menu_v3.router import menu_v3_document_router
    return await menu_v3_document_router(update, context)


async def import_text_handler(update: Update, context: ContextTypes.DEFAULT_TYPE, text):
    """Menu v3 handles pasted lists in text_router; nothing is left here."""
    return False
