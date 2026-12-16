"""Small, consistent message templates for short status replies.

These keep usage hints, denials and confirmations inside the same visual
system as the dashboards and intelligence reports.
"""
from bot.ui.emoji import get as _emoji_get
from bot.ui import design
from bot.ui.formatting import render


async def reply(update, title, lines=None, emoji=None, note_text=None, markup=None):
    body = [design.category(emoji, title)]
    if lines:
        body += ["", *lines]
    if note_text:
        body += ["", design.note(note_text)]
    return await update.message.reply_text(
        render("\n".join(body)), parse_mode="HTML", reply_markup=markup,
    )


async def denied(update, reason, title="Access Denied"):
    return await reply(
        update, title, [design.warning(reason)],
        emoji=design.GLYPH["denied"], note_text="The action was not performed.",
    )


async def usage(update, command):
    return await reply(
        update, "Command Format", [design.field("Usage", command)], emoji=(_emoji_get('ui.glyph_black_question_mark_ornament_a7c1b8', '❓')),
    )


async def done(update, title, lines=None, note_text=None, markup=None):
    return await reply(
        update, title, lines, emoji=design.GLYPH["done"],
        note_text=note_text, markup=markup,
    )


async def failed(update, title, reason):
    return await reply(
        update, title, [design.warning(str(reason)[:300])],
        emoji=design.GLYPH["bad"],
    )
