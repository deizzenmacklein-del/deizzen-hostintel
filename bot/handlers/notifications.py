"""Notifications command.  The old centre screens were deleted.

Menu v3 draws the Notifications screens.  Old ``notif:`` callbacks in old
messages are mapped to the new screens by ``bot.menu_v3.router``.
"""
from bot.middleware.auth_middleware import check_user_access
from bot.ui import design
from bot.ui.formatting import render
from bot.ui.replies import denied


async def notifications_command(update, context):
    """Open the menu v3 Notifications screen."""
    tg_id = update.effective_user.id
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, "Access not allowed: %s" % reason)
        return
    from bot.menu_v3.router import open_screen
    await open_screen(update.message, context, tg_id, "v3:notif:all:1")
