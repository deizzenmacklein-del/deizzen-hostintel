"""Notifications Centre command, category pages and individual views."""
from bot.ui.emoji import get as _emoji_get
import logging

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import ContextTypes

from bot.middleware.auth_middleware import check_user_access
from bot.ui import design
from bot.ui.formatting import render
from bot.ui.notifications_view import centre_lines, category_lines, category_buttons
from bot.ui.replies import denied
from notifications import centre

logger = logging.getLogger(__name__)

PER_PAGE = 8


async def _show(bot, chat_id, text, markup=None, edit_message=None):
    if edit_message is not None:
        try:
            return await edit_message.edit_text(text, reply_markup=markup, parse_mode="HTML")
        except Exception:
            pass
    return await bot.send_message(chat_id=chat_id, text=text, reply_markup=markup, parse_mode="HTML")


def _paste(value):
    return str(value or "")[:16].replace("T", " ")


def _ref_callback(row):
    ref_type = str(row.get("ref_type") or "").lower()
    ref_id = str(row.get("ref_id") or "")
    if not ref_id:
        return None
    if ref_type in ("scan", "host", "scan_job"):
        return "scanview:%s:menu" % ref_id
    if ref_type in ("image", "image_scan"):
        return "image:open:%s" % ref_id
    if ref_type == "invoice":
        return "invoice:view:%s" % ref_id
    if ref_type == "request":
        return "request:view:%s" % ref_id
    if ref_type == "evidence":
        return None
    return None


async def _detail_text(tg_id, row):
    lines = [
        design.category(centre.event_glyph(row.get("event")), "Notification Detail"), "",
        design.field("Notification ID", row.get("id")),
        design.field("Category", centre.category_title(row.get("category"))),
        design.field("Event", row.get("event")),
        design.field("Title", row.get("subject") or "-"),
        design.field("Created", _paste(row.get("created_at"))),
        design.field("Read state", "READ" if row.get("read_at") else "UNREAD"),
        design.field("Related reference", row.get("ref_id") or "-"),
        "",
        design.category((_emoji_get('ui.glyph_page_facing_up_c898d4', '📄')), "Message"),
        str(row.get("detail") or subject_or_empty(row)),
    ]
    return "\n".join(lines)


def subject_or_empty(row):
    return row.get("subject") if row.get("subject") is not None else row.get("event") or ""


async def _detail_markup(row):
    rows = []
    callback = _ref_callback(row)
    if callback:
        rows.append([InlineKeyboardButton((_emoji_get('ui.open_related_record_5d9a29', '🔗') + " Open Related Record"), callback_data=callback)])
    if not row.get("read_at"):
        rows.append([InlineKeyboardButton(
            (_emoji_get('ui.mark_as_read_241687', '✅') + " Mark as Read"), callback_data="notif:read:%s" % row.get("id"),
        )])
    category = row.get("category")
    if category in centre.CATEGORIES:
        rows.append([InlineKeyboardButton(
            (_emoji_get("navigation.back", "↩️") + ' Back to %s') % centre.category_title(category),
            callback_data="notif:%s" % category,
        )])
    rows.append([
        InlineKeyboardButton((_emoji_get('notifications.center', '🔔') + " Notifications"), callback_data="notif:MENU"),
        InlineKeyboardButton(("%s Main Dashboard" % _emoji_get("navigation.dashboard", '🏠')), callback_data="user:menu"),
    ])
    return InlineKeyboardMarkup(rows)


async def _list_text_and_kb(tg_id, category, page=1, unread_only=False):
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    total = await centre.count_for(tg_id, category, unread_only=unread_only)
    pages = max(1, (total + PER_PAGE - 1) // PER_PAGE)
    page = min(page, pages)
    rows = await centre.list_for(
        tg_id, category, limit=PER_PAGE, offset=(page - 1) * PER_PAGE,
        unread_only=unread_only,
    )
    counts = await centre.unread_counts(tg_id)
    title = centre.category_title(category) if category else "All Notifications"
    lines = [
        design.category(centre.category_glyph(category) if category else (_emoji_get('ui.glyph_bell_6093f9', '🔔')), title), "",
        design.field("Records", "%d · page %d/%d" % (total, page, pages)),
        design.field("Filter", "UNREAD ONLY" if unread_only else "ALL"),
        "",
    ]
    kb = []
    if not rows:
        lines.append(design.note("No notifications match this view."))
    for row in rows:
        mark = centre.event_glyph(row.get("event"))
        unread = "NEW" if not row.get("read_at") else "READ"
        lines.append(design.bullet("%s #%s · %s · %s" % (
            mark, row.get("id"), row.get("subject") or row.get("event"), unread,
        )))
        lines.append(design.note("  %s · %s%s" % (
            _paste(row.get("created_at")), row.get("detail") or "",
            (" · ref " + str(row.get("ref_id"))) if row.get("ref_id") else "",
        )))
        kb.append([InlineKeyboardButton(
            "%s #%s · %s · %s" % (mark, row.get("id"), str(row.get("subject") or row.get("event"))[:24], unread),
            callback_data="notif:view:%s" % row.get("id"),
        )])
    nav = []
    prefix = "notif:p:%s" % (category or "ALL")
    flag = "1" if unread_only else "0"
    if page > 1:
        nav.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="%s:%d:%s" % (prefix, page - 1, flag)))
    if page < pages:
        nav.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="%s:%d:%s" % (prefix, page + 1, flag)))
    if nav:
        kb.append(nav)
    kb.append([
        InlineKeyboardButton(
            (_emoji_get('ui.show_all_e1b889', '✅') + " Show All") if unread_only else (_emoji_get('ui.filter_unread_795c88', '🔎') + " Filter Unread"),
            callback_data="%s:1:%s" % (prefix, "0" if unread_only else "1"),
        ),
        InlineKeyboardButton((_emoji_get('ui.mark_all_as_read_8de79e', '✅') + " Mark All as Read"), callback_data="notif:readall"),
    ])
    if category:
        kb.append([InlineKeyboardButton((_emoji_get('notifications.center', '🔔') + " Notifications Centre"), callback_data="notif:MENU")])
    else:
        rows_btn = []
        for cat in centre.CATEGORY_ORDER:
            rows_btn.append(InlineKeyboardButton(
                "%s %s (%d)" % (centre.category_glyph(cat), centre.category_title(cat), counts.get(cat, 0)),
                callback_data="notif:%s" % cat,
            ))
        for i in range(0, len(rows_btn), 2):
            kb.append(rows_btn[i:i + 2])
    kb.append([
        InlineKeyboardButton(("%s Back" % _emoji_get("navigation.back", "↩️")), callback_data="nav:back"),
        InlineKeyboardButton((_emoji_get('ui.back_section_77b9f6', '👤') + " Back to Section"), callback_data="user:usermenu"),
    ])
    kb.append([InlineKeyboardButton(("%s Back to Main Dashboard" % _emoji_get("navigation.dashboard", '🏠')), callback_data="user:menu")])
    return "\n".join(lines), InlineKeyboardMarkup(kb)


async def notifications_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Open the Notifications Centre."""
    tg_id = update.effective_user.id
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, "Access not allowed: %s" % reason)
        return
    counts = await centre.unread_counts(tg_id)
    text = render("\n".join(centre_lines(counts)))
    markup = InlineKeyboardMarkup(
        [[InlineKeyboardButton((_emoji_get('ui.view_all_notifications_a0d990', '📋') + " View All Notifications"), callback_data="notif:ALL")],
         [InlineKeyboardButton((_emoji_get('ui.mark_all_as_read_8de79e', '✅') + " Mark All as Read"), callback_data="notif:readall")],
         *list(category_buttons(with_nav=True).inline_keyboard)]
    )
    await update.message.reply_text(text, parse_mode="HTML", reply_markup=markup)


async def notifications_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    tg_id = q.from_user.id
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await q.answer("Access not allowed.", show_alert=True)
        return
    try:
        await q.answer()
    except Exception:
        pass
    data = str(q.data or "")
    payload = data.split(":", 1)[1] if ":" in data else "MENU"
    parts = payload.split(":")
    head = parts[0]
    edit = getattr(q, "message", None)

    if head == "MENU":
        counts = await centre.unread_counts(tg_id)
        markup = InlineKeyboardMarkup([
            [InlineKeyboardButton((_emoji_get('ui.view_all_notifications_a0d990', '📋') + " View All Notifications"), callback_data="notif:ALL")],
            [InlineKeyboardButton((_emoji_get('ui.mark_all_as_read_8de79e', '✅') + " Mark All as Read"), callback_data="notif:readall")],
            *list(category_buttons(with_nav=True).inline_keyboard),
        ])
        await _show(context.bot, q.message.chat_id, render("\n".join(centre_lines(counts))), markup, edit)
        return

    if head == "ALL":
        text, markup = await _list_text_and_kb(tg_id, None, 1, False)
        await _show(context.bot, q.message.chat_id, render(text), markup, edit)
        return

    if head == "readall":
        await centre.mark_read(tg_id)
        counts = await centre.unread_counts(tg_id)
        markup = InlineKeyboardMarkup([
            [InlineKeyboardButton((_emoji_get('ui.view_all_notifications_a0d990', '📋') + " View All Notifications"), callback_data="notif:ALL")],
            [InlineKeyboardButton((_emoji_get('ui.mark_all_as_read_8de79e', '✅') + " Mark All as Read"), callback_data="notif:readall")],
            *list(category_buttons(with_nav=True).inline_keyboard),
        ])
        await _show(context.bot, q.message.chat_id, render("\n".join(centre_lines(counts))), markup, edit)
        return

    if head == "view" or head == "read":
        try:
            notification_id = int(parts[1])
        except (IndexError, ValueError):
            await _show(context.bot, q.message.chat_id,
                        render(design.warning("Invalid notification reference.")), None, edit)
            return
        row = await centre.get(tg_id, notification_id)
        if not row:
            await _show(context.bot, q.message.chat_id, render("\n".join([
                design.category(design.GLYPH["denied"], "Notification Not Available"), "",
                design.warning("That notification does not belong to this account."),
            ])), InlineKeyboardMarkup([[
                InlineKeyboardButton((_emoji_get('notifications.center', '🔔') + " Notifications"), callback_data="notif:MENU"),
            ]]), edit)
            return
        if head == "read" or not row.get("read_at"):
            row = await centre.mark_one(tg_id, notification_id) or row
        await _show(context.bot, q.message.chat_id, render(await _detail_text(tg_id, row)),
                    await _detail_markup(row), edit)
        return

    if head == "p":
        category = parts[1] if len(parts) > 1 else "ALL"
        if category == "ALL":
            category = None
        elif category not in centre.CATEGORIES:
            category = None
        page = 1
        if len(parts) > 2:
            try:
                page = int(parts[2])
            except ValueError:
                page = 1
        unread_only = len(parts) > 3 and parts[3] == "1"
        text, markup = await _list_text_and_kb(tg_id, category, page, unread_only)
        await _show(context.bot, q.message.chat_id, render(text), markup, edit)
        return

    if payload not in centre.CATEGORIES:
        await _show(
            context.bot, q.message.chat_id,
            render("\n".join([design.warning("Unknown notification category.")])),
            category_buttons(with_nav=True), edit,
        )
        return
    text, markup = await _list_text_and_kb(tg_id, payload, 1, False)
    await _show(context.bot, q.message.chat_id, render(text), markup, edit)
