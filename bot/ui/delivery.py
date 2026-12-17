"""Ordered Telegram file delivery.

Rules:
1. Send optional notification/report information first.
2. Send the actual document and attach related controls to the document itself.
3. If the client cannot attach controls, send them only after the document.

Never put a control message in front of the document and never edit an old
message after the document has been delivered.
"""
from bot.ui.formatting import render


async def notify_before_document(message, info_text=None, parse_mode="HTML"):
    """Send a readable notification before the document, when applicable."""
    if not info_text:
        return None
    sender = getattr(message, "reply_text", None)
    if sender is None:
        return None
    try:
        return await sender(
            render(info_text), parse_mode=parse_mode,
            disable_web_page_preview=True,
        )
    except TypeError:
        try:
            return await sender(render(info_text))
        except Exception:
            return None
    except Exception:
        return None


async def send_document_with_controls(message, document, filename,
                                      controls=None, caption=None,
                                      info_text=None):
    """Deliver optional info, then the document with attached controls.

    Returns the sent document message when the client exposes it.  Raises
    ``RuntimeError`` when the document itself fails, so the caller can show a
    failure screen without sending controls before the file.
    """
    await notify_before_document(message, info_text)
    kwargs = {"document": document, "filename": filename}
    if controls is not None:
        kwargs["reply_markup"] = controls
    if caption:
        kwargs["caption"] = render(caption)[:1024]
        kwargs["parse_mode"] = "HTML"
    try:
        return await message.reply_document(**kwargs)
    except TypeError:
        # Test doubles or simple clients may only support document/filename.
        sent = await message.reply_document(document=document, filename=filename)
        if controls is not None:
            text_sender = getattr(message, "reply_text", None)
            if text_sender is not None:
                await text_sender(
                    render("📥 <b>Report File Ready</b>\n📄 Choose the next action below."),
                    parse_mode="HTML",
                    reply_markup=controls,
                )
        return sent
