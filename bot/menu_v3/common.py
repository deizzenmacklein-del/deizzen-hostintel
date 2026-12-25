"""Shared pieces for the rebuilt menu system (menu v3).

Every screen in this package follows the same rules:
- every button, title, field and message has an emoji;
- buttons are two per row, an odd last button is alone;
- every inner screen ends with Back | Menu;
- lists show five items per page, newest first, with Prev | Next;
- the message is edited in place;
- lists have an empty state with a next action and errors say what to do.
"""
import re
from urllib.parse import quote, unquote

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.keyboards import layout
from bot.ui.formatting import render, esc

PER_PAGE = 5
BACK_LABEL = "⬅️ Back"
MENU_LABEL = "📂 Menu"

# A leading emoji is required before any button label text.
_EMOJI_HEAD = re.compile(
    "^[^0-9A-Za-z\\u00C0-\\u024F]+", re.UNICODE
)


def has_emoji(label):
    text = str(label or "").strip()
    if not text:
        return False
    first = text[0]
    if not first.isalnum() and not first.isspace():
        return True
    # A trailing or middle symbol (for example "Next \u25b6\ufe0f") also counts.
    return any(ord(char) > 0x2190 for char in text)


def btn(label, callback_data):
    """One inline button.  The label must already start with an emoji."""
    text = str(label or "").strip()
    if not has_emoji(text):
        text = "📌 " + text
    return InlineKeyboardButton(text, callback_data=callback_data)


def nav_rows(back="v3:back", menu="v3:menu"):
    return [[
        btn(BACK_LABEL, back),
        btn(MENU_LABEL, menu),
    ]]


def pager_row(prefix, page, pages):
    """Prev | Next row; only shown when the list has more than one page."""
    if pages <= 1:
        return []
    row = []
    if page > 1:
        row.append(btn("◀️ Prev", "%s:%d" % (prefix, page - 1)))
    if page < pages:
        row.append(btn("Next ▶️", "%s:%d" % (prefix, page + 1)))
    return [row] if row else []


def keyboard(buttons, back="v3:back", menu="v3:menu", pager=None,
            dashboard="user:menu"):
    """Two buttons per row, optional pager row, then Back | Menu, then Main Dashboard."""
    rows = layout.chunk_buttons(list(buttons or []), 2)
    if pager:
        rows.extend(pager)
    rows.extend(nav_rows(back=back, menu=menu))
    rows.append([btn("🏠 Main Dashboard", dashboard)])
    return InlineKeyboardMarkup(rows)


def encode(value):
    return quote(str(value or ""), safe="")


def decode(value):
    return unquote(str(value or ""))


def paginate(items, page, per_page=PER_PAGE):
    try:
        page = max(1, int(page or 1))
    except (TypeError, ValueError):
        page = 1
    total = len(items)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    start = (page - 1) * per_page
    return items[start:start + per_page], page, pages, total


def chunk(items, size, prefix, suffix=""):
    """Yield buttons for paginated callback prefixes."""
    return list(items)


async def show(q, text, markup, raw=False):
    """Edit the tapped message in place, with safe fallbacks.

    Older messages that no longer own navigation are edited too: the spec
    requires every screen to replace its own message, and old buttons in old
    messages open the matching new screen.
    """
    from bot.ui import screens
    body = text if raw or "<b>" in str(text or "") or "<i>" in str(text or "") else render(text)
    try:
        await q.edit_message_text(
            body, reply_markup=markup, parse_mode="HTML",
            disable_web_page_preview=True,
        )
        screens.remember(q, None, "screen")
        return None
    except Exception as exc:
        if "not modified" in str(exc).lower():
            return None
    try:
        message = await q.message.edit_text(
            body, reply_markup=markup, parse_mode="HTML",
            disable_web_page_preview=True,
        )
        screens.remember(q, None, "screen")
        return message
    except Exception as exc:
        if "not modified" in str(exc).lower():
            return None
    message = await q.message.reply_text(
        body, reply_markup=markup, parse_mode="HTML",
        disable_web_page_preview=True,
    )
    screens.remember(q, message, "screen")
    return message


async def answer(q):
    try:
        await q.answer()
    except Exception:
        pass


def error_page(title, what_happened, what_to_do, back="v3:back", menu="v3:menu"):
    lines = [
        "⚠️ " + str(title),
        "",
        "❗ " + str(what_happened),
        "👉 " + str(what_to_do),
    ]
    return "\n".join(lines), keyboard([], back=back, menu=menu)


def empty_page(title, message, actions, back="v3:back", menu="v3:menu"):
    lines = ["📭 " + str(title), "", "ℹ️ " + str(message), "",
             "👉 Choose a next action below."]
    return "\n".join(lines), keyboard(actions, back=back, menu=menu)


def safe_text(value, limit=200):
    text = " ".join(str(value or "").split())
    return esc(text[:limit])


# --- Date helpers -----------------------------------------------------------

def parse_dt(value):
    from datetime import datetime, timezone
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def fmt_date(value):
    """22 Dec 2026"""
    dt = parse_dt(value)
    if not dt:
        return "-"
    return dt.strftime("%d %b %Y")


def fmt_datetime(value):
    """22 Dec 2026, 18:41"""
    dt = parse_dt(value)
    if not dt:
        return "-"
    return dt.strftime("%d %b %Y, %H:%M")


def day_label(value, today=None):
    from datetime import datetime, timezone, timedelta
    dt = parse_dt(value)
    if not dt:
        return "Unknown date"
    now = today or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    dt_day = dt.astimezone(now.tzinfo).date()
    today_day = now.astimezone(now.tzinfo).date()
    if dt_day == today_day:
        return "Today"
    if dt_day == today_day - timedelta(days=1):
        return "Yesterday"
    return dt.strftime("%d %b %Y")


def short_stamp(value):
    dt = parse_dt(value)
    if not dt:
        return "-"
    now = parse_dt(datetime_now())
    day = day_label(value, now)
    if day in ("Today", "Yesterday"):
        return "%s %s" % (day, dt.strftime("%H:%M"))
    return dt.strftime("%d %b %Y")


def datetime_now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


# --- Shared input-state cleanup --------------------------------------------

_INPUT_STATE_KEYS = (
    "scan_mode", "scan_cats", "discovery_mode", "image_mode", "import_mode",
    "ws_mode", "v3_flow", "v3_search_reports",
)
_ADMIN_PROMPT_KEYS = (
    "admin_ua_mode", "admin_src_mode", "admin_emoji_mode", "admin_sys_mode",
    "admin_rep_mode", "admin_msg_mode", "admin_inv_edit",
)


def clear_input_state(context):
    """Clear every armed input flow so a menu/tool switch never reuses it."""
    user_data = getattr(context, "user_data", None)
    if not isinstance(user_data, dict):
        return
    for key in _INPUT_STATE_KEYS:
        user_data.pop(key, None)
    for key in _ADMIN_PROMPT_KEYS:
        user_data.pop(key, None)
