"""Notifications Centre presentation.

The centre is one page: a heading, one line per category with its unread count,
then the newest events of the category the reader opened.
"""
from bot.ui.emoji import get as _emoji_get
from bot.ui import design
from notifications import centre


def _stamp(value):
    text = str(value or "")
    return text[:16].replace("T", " ")


def centre_lines(counts, total=None):
    """The Notifications Centre overview."""
    lines = design.signature("Notifications Centre")
    lines.append("")
    lines.append(design.field("Unread", total if total is not None else sum(counts.values())))
    lines.append("")
    for category in centre.CATEGORY_ORDER:
        glyph = centre.category_glyph(category)
        unread = counts.get(category, 0)
        mark = design.GLYPH["ok"] if unread else design.GLYPH["unknown"]
        lines.append("- %s %s · %s %d" % (glyph, centre.category_title(category), mark, unread))
    lines.append("")
    lines.append(design.note("Host acknowledgements, requests, discovery updates and system events live here."))
    lines.extend(design.footer())
    return lines


def category_lines(category, rows, unread=None):
    """One category page, newest event first."""
    glyph = centre.category_glyph(category)
    lines = design.signature(centre.category_title(category))
    lines.append("")
    if not rows:
        lines.append(design.note("No events in this category."))
        lines.extend(design.footer())
        return lines
    for row in rows:
        mark = centre.event_glyph(row["event"])
        subject = str(row["subject"] or "").strip()
        detail = str(row["detail"] or "").strip()
        head = "%s %s" % (mark, subject) if subject else "%s %s" % (mark, row["event"])
        lines.append("- %s" % head)
        meta = [_stamp(row["created_at"])]
        if detail:
            meta.append(detail)
        if not row["read_at"]:
            meta.append("NEW")
        lines.append(design.note(" · ".join(part for part in meta if part)))
    if unread is not None:
        lines.append("")
        lines.append(design.field("Unread", unread))
    lines.extend(design.footer())
    return lines


def category_buttons(prefix="notif", with_nav=False):
    """Rows of category buttons, so the centre is a working menu."""
    from telegram import InlineKeyboardButton
    from bot.keyboards import layout
    content = [InlineKeyboardButton(
        (_emoji_get('notifications.center', '🔔') + " All Notifications"),
        callback_data="%s:ALL" % prefix,
    )]
    for category in centre.CATEGORY_ORDER:
        glyph = centre.category_glyph(category)
        content.append(InlineKeyboardButton(
            "%s %s" % (glyph, centre.category_title(category)),
            callback_data="%s:%s" % (prefix, category),
        ))
    navigation = []
    if with_nav:
        from bot.keyboards.user_kb import nav_rows
        navigation = nav_rows("user:usermenu", include_back=True)
    return layout.make_keyboard(content, navigation)
