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


async def show_user_history(q, tg_id):
    from database.db import get_db
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup

    db = await get_db()
    rows = await db.fetchall(
        "SELECT * FROM scan_jobs WHERE user_telegram_id=? ORDER BY id DESC LIMIT 20",
        (tg_id,),
    )
    if not rows:
        await callbacks.say(
            q, "<b>🗂️ MY SCAN HISTORY</b>\n\n<i>No scans yet.</i>",
            markup=back_to_user_menu(),
        )
        return
    lines = [
        design.category("🗂️", "My Scan History"), "",
        design.note("Tap a scan to reopen its report."),
    ]
    buttons = []
    for r in rows[:8]:
        glyph, _ = design.status_word(r["status"])
        lines.append("")
        lines.append(f"{glyph} {r['scan_type']} · {r['job_id']}")
        lines.append(f"{r['target']} · {r['status']} · {str(r['created_at'])[:16]}")
        buttons.append(InlineKeyboardButton(
            f"📂 {r['target'][:18]} · {r['status'][:10]}",
            callback_data=(
                f"dscan:{r['job_id']}:menu" if r["scan_type"] == "DISCOVERY"
                else f"scanview:{r['job_id']}:menu"
            ),
        ))
    rows_kb = [buttons[i:i + 2] for i in range(0, len(buttons), 2)]
    rows_kb.append([InlineKeyboardButton("⬅️ Back to Dashboard", callback_data="user:menu")])
    await callbacks.say(q, render("\n".join(lines)), markup=InlineKeyboardMarkup(rows_kb))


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
    await callbacks.say(q, render("\n".join(lines)), markup=back_to_user_menu())


async def show_help(q):
    lines = [
        design.category("❓", "Help and Commands"), "",
        design.category("🔍", "Host Scanner"),
        design.field("Command", "/scan <host>"),
        design.category("🎛️", "Custom and Bulk"),
        design.field("Ports", "/ports <host> [ports]"),
        design.category("🛰️", "SNI Analysis"),
        design.field("Command", "/sni <hostname> [ip]"),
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
    await callbacks.say(q, render("\n".join(lines)), markup=back_to_user_menu())


callbacks.show_user_history = show_user_history
callbacks.show_account = show_account
callbacks.show_help = show_help
if not hasattr(callbacks, "category_line"):
    callbacks.category_line = design.category
