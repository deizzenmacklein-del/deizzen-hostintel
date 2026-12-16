"""Compatibility wrappers for History, Account and Help.

The callback module owns the real implementations.  These wrappers keep the
old names available for callers that imported them directly and delegate to
the current screens so both routes stay identical.
"""
from bot.handlers import callbacks

_BASE_SHOW_HISTORY = callbacks.show_user_history
_BASE_SHOW_ACCOUNT = callbacks.show_account
_BASE_SHOW_HELP = callbacks.show_help


async def show_user_history(q, tg_id, page=1, per_page=8):
    return await _BASE_SHOW_HISTORY(q, tg_id, page, per_page)


async def show_account(q, tg_id):
    return await _BASE_SHOW_ACCOUNT(q, tg_id)


async def show_help(q):
    return await _BASE_SHOW_HELP(q)


callbacks.show_user_history = show_user_history
callbacks.show_account = show_account
callbacks.show_help = show_help
