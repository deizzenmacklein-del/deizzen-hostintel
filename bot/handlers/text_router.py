"""Plain-text router: text typed after choosing a scan mode becomes a scan target."""
from bot.ui.emoji import get as _emoji_get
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

    from bot.handlers.callbacks import ADMIN_TEXT_PROMPT_KEYS

    def _clear_admin_prompts():
        for key in ADMIN_TEXT_PROMPT_KEYS:
            context.user_data.pop(key, None)

    # Menu v3 input flows own the next message while they are armed.
    from bot.menu_v3.router import menu_v3_text_router
    if await menu_v3_text_router(update, context, text):
        return
    from bot.menu_v3.common import clear_input_state
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    if text.strip().lower() in {"back", "main menu", "menu", "cancel", "home"}:
        clear_input_state(context)
        await update.message.reply_text(
            "🏠 MAIN MENU",
            reply_markup=InlineKeyboardMarkup(
                [[InlineKeyboardButton("🏠 Main Menu", callback_data="v3:menu")]]),
            parse_mode="HTML",
        )
        return

    if context.user_data.get("ws_mode"):
        context.user_data.pop("ws_mode", None)
        _clear_admin_prompts()
        from bot.handlers.ws_ops import ws_run
        await ws_run(update, context, text)
        return

    # An armed user workflow takes priority over any stale administrator text
    # prompt.  The next message is a scan target, not an admin input field.
    user_prompt = any(context.user_data.get(key) for key in (
        "scan_mode", "discovery_mode", "image_mode", "import_mode",
    ))
    if user_prompt:
        _clear_admin_prompts()
    else:
        # Administrator feature text prompts (search, edit, announcements).
        for module_name, func_name in (
            ("bot.handlers.users_access", "handle_text"),
            ("bot.handlers.source_registry", "handle_text"),
            ("bot.handlers.emoji_ops", "handle_text"),
            ("bot.handlers.system_admin", "handle_text"),
            ("bot.handlers.reporting_ops", "handle_text"),
            ("bot.handlers.message_users", "handle_text"),
            ("bot.handlers.invoice_admin", "handle_text"),
            ("bot.handlers.registry_views", "handle_text"),
        ):
            try:
                mod = __import__(module_name, fromlist=[func_name])
                if await getattr(mod, func_name)(update, context, text):
                    return
            except Exception as e:
                logger.debug("text prompt handler %s skipped: %s", module_name, e)

    if context.user_data.get("import_mode"):
        from bot.handlers.import_ops import import_text_handler
        if await import_text_handler(update, context, text):
            return

    if context.user_data.get("image_mode"):
        # An upload prompt is for an image, not a hostname.  Clear the mode so
        # ordinary text cannot silently start a different workflow.
        context.user_data.pop("image_mode", None)
        lines = [
            design.category((_emoji_get('ui.glyph_frame_with_picture_91a642', '🖼️')), "Image Scanner"), "",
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
            design.note((_emoji_get('ui.then_send_domain_hostname_url_e04c22', '🔎') + " Then send a domain, hostname, URL or IP address.")),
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
