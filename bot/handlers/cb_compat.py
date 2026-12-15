"""Corrected callback screens for History, Account and Help.

These three screens used a helper name that no longer exists, so tapping the
button raised an error.  They are defined here in full, with the new scan
wording, and installed onto the callback module when this module is imported.
The callback router keeps its own names, so it calls these versions.
"""
from bot.ui import design
from bot.ui.formatting import render
from bot.keyboards.user_kb import back_to_user_menu
from bot.handlers import callbacks

_BASE_SHOW_HISTORY = callbacks.show_user_history


async def show_user_history(q, tg_id, page=1, per_page=8):
    """Compatibility wrapper around the paginated history screen."""
    return await _BASE_SHOW_HISTORY(q, tg_id, page, per_page)


async def show_account(q, tg_id):
    from security.auth import get_user

    u = await get_user(tg_id)
    if not u:
        await callbacks.page_message(
            q, "My Account", [design.note("No account found.")],
            markup=back_to_user_menu(), emoji=design.GLYPH["user"],
        )
        return
    lines = [
        design.category("👤", "My Account"), "",
        design.field("Telegram ID", u["telegram_id"]),
        design.field("Username", u["username"]),
        design.field("State", u["state"]),
        design.field("Registered", u["created_at"]),
        design.field("Last activity", u["last_activity"]),
    ]
    await callbacks.replace_screen(q, render("\n".join(lines)), markup=back_to_user_menu())


async def show_help(q):
    lines = [
        design.category("❓", "Help and Commands"), "",
        design.category("🔍", "Host Scanner"),
        design.field("Command", "/scan <host>"),
        design.category("🎛️", "Custom and Bulk"),
        design.field("Ports", "/ports <host> [ports]"),
        design.category("🖼️", "Image Scanner"),
        design.field("Command", "/image · or send a screenshot"),
        design.field("Output", "OCR targets → Host Scanner / Subdomain Discovery"),
        design.category("🌐", "WebSocket Test"),
        design.field("Command", "/ws <wss://endpoint>"),
        design.category("🔍", "Subdomain Discovery"),
        design.field("Command", "/discover <domain>"),
        design.category("🗂️", "History and Account"),
        design.field("History", "/history"),
        design.field("Account", "/account"),
        "",
        design.note("All tools are also available as buttons on the dashboard."),
    ]
    await callbacks.replace_screen(q, render("\n".join(lines)), markup=back_to_user_menu())


callbacks.show_user_history = show_user_history
callbacks.show_account = show_account
callbacks.show_help = show_help
if not hasattr(callbacks, "category_line"):
    callbacks.category_line = design.category
