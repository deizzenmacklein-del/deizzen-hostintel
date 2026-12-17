"""Registry views: the host list and one host with its change history.

The registry already records a history for every host it touches.  This module
makes that history reachable from the admin registry page, in one small
handler of its own, so the main callback router stays untouched.
"""
from bot.ui.emoji import get as _emoji_get
import logging

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import ContextTypes

from bot.handlers.callbacks import admin_page, page_message, say
from bot.keyboards.admin_kb import back_to_admin_menu
from bot.ui import design
from database.db import get_db
from registry.registry import get_registry_entry, get_registry_page
from security.auth import has_permission, is_admin

logger = logging.getLogger(__name__)

PER_PAGE = 8
REQUIRED_PERMISSION = "scan_management"
PREFIX = "admin:registry"


async def _denied(q, text="Administrator access is required."):
    await page_message(
        q, "Unauthorized", [design.warning(text)],
        markup=back_to_admin_menu(), emoji=design.GLYPH["denied"],
    )


def _number_from(data):
    try:
        return int(data.rsplit(":", 1)[-1])
    except (TypeError, ValueError):
        return None


async def registry_router(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Route the admin registry pages: the list, its pages, and one host."""
    q = update.callback_query
    if q is None:
        return
    data = q.data or ""
    if not data.startswith(PREFIX):
        return
    tg_id = q.from_user.id
    await q.answer()
    if not await is_admin(tg_id):
        await _denied(q)
        return
    if not await has_permission(tg_id, REQUIRED_PERMISSION):
        await _denied(q, "This account lacks the required permission.")
        return
    from bot.handlers.callbacks import _apply_navigation
    if context is not None and getattr(context, "user_data", None) is not None:
        _apply_navigation(data, context.user_data)
    if data.startswith(PREFIX + ":host:"):
        await registry_host_page(q, _number_from(data))
        return
    page = _number_from(data) if data.startswith(PREFIX + ":page:") else 1
    await registry_list_page(q, page if page and page > 0 else 1)


async def get_registry_detail(registry_number, history_limit=10):
    """One registry entry with its recent change history, newest first.

    The registry already records this history, so the view reads the same rows
    instead of keeping a second copy of the record.
    """
    entry = await get_registry_entry(registry_number=registry_number)
    if not entry:
        return None
    db = await get_db()
    history = await db.fetchall(
        "SELECT change_type, field_name, old_value, new_value, changed_at "
        "FROM registry_history WHERE registry_number=? ORDER BY id DESC LIMIT ?",
        (registry_number, history_limit),
    )
    return {"entry": entry, "history": history or []}


async def registry_list_page(q, page=1, per_page=PER_PAGE):
    """One page of the registry, with a button per host."""
    if page < 1:
        page = 1
    rows, total = await get_registry_page(page=page, per_page=per_page)
    if not rows:
        await page_message(
            q, "Registry Empty", [design.note("No hosts have been registered yet.")],
            markup=back_to_admin_menu(), emoji=design.GLYPH["history"],
        )
        return
    lines = [
        design.note(f"Page {page} · total {total} hosts."),
        design.note("Tap a host number for its full record and change history."),
    ]
    for r in rows:
        lines.append("")
        lines.append(design.status_field(f"#{r['registry_number']} {r['host']}", r["status"]))
        lines.append(f"{_emoji_get('ui.ip_hosting_f83377', '🌍')} IP: {r['resolved_ip']} · {_emoji_get('ui.http_https_4f588b', '🌐')} HTTP: {r['http_status']}")
        if r.get("submitted_by") is not None:
            submitter = str(r.get("submitted_by"))
            if r.get("submitted_username"):
                submitter += " (@" + str(r.get("submitted_username")).lstrip("@") + ")"
            lines.append(f"{_emoji_get('user.account', '👤')} Submitted by: {submitter}")
        if r["server_tech"]:
            lines.append(design.note(r["server_tech"]))
    host_row = [
        InlineKeyboardButton(
            f"#{r['registry_number']}",
            callback_data=f"{PREFIX}:host:{r['registry_number']}",
        )
        for r in rows
    ]
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data=f"{PREFIX}:page:{page-1}"))
    if page * per_page < total:
        nav.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data=f"{PREFIX}:page:{page+1}"))
    keyboard = [host_row] + ([nav] if nav else [])
    keyboard.extend(back_to_admin_menu().inline_keyboard)
    await say(q, admin_page("Registry", lines), markup=InlineKeyboardMarkup(keyboard))


async def registry_host_page(q, registry_number):
    """One host, its stored fields and the history recorded for it."""
    if registry_number is None:
        await page_message(
            q, "Registry Host", [design.note("That host number is not valid.")],
            markup=back_to_admin_menu(), emoji=design.GLYPH["history"],
        )
        return
    detail = await get_registry_detail(registry_number)
    if not detail:
        await page_message(
            q, "Host Not Found",
            [design.note(f"No registry entry has the number {registry_number}.")],
            markup=back_to_admin_menu(), emoji=design.GLYPH["history"],
        )
        return
    entry = detail["entry"]
    lines = [
        design.field("Host", entry["host"]),
        design.field("IP", entry["resolved_ip"]),
        design.field("HTTP", entry["http_status"]),
        design.field("Server", entry["server_tech"]),
        design.field("OS hint", entry["os_indicator"]),
        design.field("CDN", entry["cdn_proxy"]),
        design.status_field("Status", entry["status"]),
        design.field("Confidence", entry["confidence"]),
        design.field("First seen", str(entry["first_discovered"])[:19]),
        design.field("Last verified", str(entry["last_verified"])[:19]),
        design.field("Monitoring", "ON" if entry.get("monitoring_enabled") else "OFF"),
        design.field("Submitted by", entry.get("submitted_by") or "not recorded"),
        design.field("Submitter username",
                    ("@" + str(entry.get("submitted_username")).lstrip("@"))
                    if entry.get("submitted_username") else "not recorded"),
        design.field("Submission source", entry.get("submission_source") or "not recorded"),
        design.field("Submitted at", str(entry.get("submitted_at"))[:19]
                    if entry.get("submitted_at") else "not recorded"),
        "",
        design.category((_emoji_get('ui.glyph_clock_face_four_oclock_ac3102', '🕓')), "Change History"),
    ]
    if detail["history"]:
        for row in detail["history"]:
            field = row["field_name"] or "entry"
            old = row["old_value"] if row["old_value"] is not None else "-"
            new = row["new_value"] if row["new_value"] is not None else "-"
            lines.append(f"{row['change_type']} · {field}: {old} → {new}")
            lines.append(design.note(str(row["changed_at"])[:19]))
    else:
        lines.append(design.note("No changes recorded yet."))
    from bot.keyboards.user_kb import BACK_SUBMENU, BACK_SECTION, MAIN_DASHBOARD, back_row
    back = InlineKeyboardButton(BACK_SUBMENU, callback_data=PREFIX)
    await say(
        q, admin_page(f"Host #{entry['registry_number']}", lines),
        markup=InlineKeyboardMarkup([
            back_row(),
            [back, InlineKeyboardButton(BACK_SECTION, callback_data="admin:menu")],
            [InlineKeyboardButton(MAIN_DASHBOARD, callback_data="admin:menu")],
        ]),
    )
