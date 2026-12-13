"""Small user commands."""
import logging
from bot.middleware.auth_middleware import check_user_access
from bot.ui import design
from bot.ui.formatting import render
from bot.ui.replies import denied, reply
from database.db import get_db
from telegram import Update
from telegram.ext import ContextTypes


logger = logging.getLogger(__name__)


async def history_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    db = await get_db()
    rows = await db.fetchall("SELECT job_id, scan_type, target, status, created_at FROM scan_jobs WHERE user_telegram_id=? ORDER BY id DESC LIMIT 20", (tg_id,))
    if not rows:
        await reply(update, "Scan History", [design.note("No scans yet.")], emoji=design.GLYPH["history"])
        return
    lines = design.signature("Scan History")
    lines.append("")
    for r in rows:
        glyph, _ = design.status_word(r["status"])
        lines.append(f"{glyph} {r['job_id']} · {r['scan_type']}")
        lines.append(f"{r['target']} · {r['status']} · {str(r['created_at'])[:16]}")
        lines.append("")
    await update.message.reply_text(render("\n".join(lines)), parse_mode="HTML")

async def account_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    from security.auth import get_user
    u = await get_user(tg_id)
    if not u:
        await reply(update, "My Account", [design.note("No account found.")], emoji=design.GLYPH["user"])
        return
    lines = design.signature("My Account")
    lines.append("")
    lines.append(design.field("Telegram ID", u["telegram_id"]))
    lines.append(design.field("Username", u["username"]))
    lines.append(design.field("State", u["state"]))
    lines.append(design.field("Registered", u["created_at"]))
    lines.append(design.field("Last activity", u["last_activity"]))
    await update.message.reply_text(render("\n".join(lines)), parse_mode="HTML")

async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    lines = design.signature("Help and Commands")
    lines.append("")
    for tool, cmd in (
        ("Host scanner", "/scan <target>"),
        ("Ports and services", "/ports <host> [ports]"),
        ("Image Scanner", "UNVERIFIED · planned, not operational"),
        ("WebSocket test", "/ws <endpoint>"),
        ("Subdomain discovery", "/discover <domain>"),
        ("Scan history", "/history"),
        ("Account", "/account"),
    ):
        lines.append(design.field(tool, cmd))
    lines.append("")
    lines.append(design.note("Every tool is also a button on the dashboard."))
    await update.message.reply_text(render("\n".join(lines)), parse_mode="HTML")
