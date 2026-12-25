"""Daily report action callbacks.

Buttons on the daily report notification and its document act on the report
that owns them.  A response goes to the current conversation position when a
report is old, or updates that report message when it still owns the screen.
No callback edits an unrelated dashboard message.
"""
import logging

from bot.ui import design
from bot.ui.formatting import render
from telegram.error import BadRequest
from telegram import InlineKeyboardButton

from bot.keyboards.user_kb import back_to_user_menu
from bot.ui.replies import denied
from security.auth import is_primary_owner

logger = logging.getLogger(__name__)


async def _show_error(q, title, message):
    from bot.handlers.callbacks import page_message
    await page_message(
        q, title, [design.warning(message)],
        markup=back_to_user_menu(), emoji=design.GLYPH["warning"],
    )


async def _send_fallback_controls(message, report_row, filename, controls):
    await message.reply_text(
        render("\n".join([
            design.category("📥", "Daily Report Download"),
            design.field("📅 Report date", report_row.get("report_date")),
            design.field("📄 File", filename),
            design.note("📋 Choose the next action below."),
        ])),
        reply_markup=controls, parse_mode="HTML",
        disable_web_page_preview=True,
    )


async def _download(q, report_row, text, report_id):
    from reports.daily_report import document_markup, report_file

    doc, filename = report_file(report_row, text)
    controls = document_markup(report_id)
    caption = render("\n".join([
        design.category("📥", "Daily Report Download"),
        design.field("📅 Report date", report_row.get("report_date")),
        design.field("📄 File", filename),
        design.note("📋 Daily report controls are attached to this document."),
    ]))[:1024]
    message = q.message
    sent = None
    try:
        sent = await message.reply_document(
            document=doc, filename=filename, caption=caption,
            parse_mode="HTML", reply_markup=controls,
        )
    except TypeError:
        # Minimal test or client double without attachment support: the
        # document still comes before its controls.
        sent = await message.reply_document(document=doc, filename=filename)
        await _send_fallback_controls(message, report_row, filename, controls)
    except BadRequest as exc:
        detail = str(exc).lower()
        if not any(token in detail for token in (
            "reply_markup", "parse_mode", "inline keyboard", "can't parse",
        )):
            raise
        sent = await message.reply_document(document=doc, filename=filename)
        await _send_fallback_controls(message, report_row, filename, controls)
    # The document now owns the controls; remove duplicates from the report.
    for target in (q, message):
        method = getattr(target, "edit_message_reply_markup", None)
        if method is None:
            continue
        try:
            await method(reply_markup=None)
            break
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
            continue
    return sent


async def _resolve_report(report_id, tg_id):
    """Find an owner report, or rebuild a current owner-only preview."""
    from reports.daily_report import build_daily_preview, get_daily_report

    report_id = str(report_id or "")
    if report_id.startswith("DAILY-PREVIEW-"):
        if not is_primary_owner(tg_id):
            return None
        preview = await build_daily_preview(tg_id)
        if preview["report_id"] != report_id:
            return None
        return preview
    return await get_daily_report(report_id, tg_id)


async def previewdaily_command(update, context):
    """Send the current daily report and its controls only to the owner."""
    user = getattr(update, "effective_user", None)
    tg_id = getattr(user, "id", None)
    if tg_id is None or not is_primary_owner(tg_id):
        await denied(
            update, "This command is available only to the primary owner.",
            title="Owner Only",
        )
        return
    message = getattr(update, "message", None)
    chat = (getattr(update, "effective_chat", None)
            or getattr(message, "chat", None))
    if getattr(chat, "id", None) != tg_id:
        await denied(
            update, "Use /previewdaily in a private chat with the bot.",
            title="Private Chat Required",
        )
        return
    from reports.daily_report import build_daily_preview, report_markup
    preview = await build_daily_preview(tg_id)
    await message.reply_text(
        render(preview["text"]),
        reply_markup=report_markup(preview["report_id"]),
        parse_mode="HTML",
        disable_web_page_preview=True,
    )


async def handle_daily_callback(q, context, tg_id, data):
    """Handle ``daily:view:<id>`` and ``daily:download:<id>`` callbacks."""
    from reports.daily_report import report_markup, report_text
    from bot.handlers.callbacks import replace_screen

    parts = str(data or "").split(":")
    action = parts[1] if len(parts) > 1 else ""
    report_id = parts[2] if len(parts) > 2 else ""
    report_row = await _resolve_report(report_id, tg_id)
    if not report_row:
        await _show_error(
            q, "Daily Report Not Available",
            "This daily report is not available for your account.",
        )
        return
    text = await report_text(report_row)
    if action == "view":
        await replace_screen(q, render(text), markup=report_markup(report_id))
        return
    if action == "download":
        await _download(q, report_row, text, report_id)
        return
    await _show_error(
        q, "Invalid Daily Report Action",
        "That daily report action is not recognised.",
    )
