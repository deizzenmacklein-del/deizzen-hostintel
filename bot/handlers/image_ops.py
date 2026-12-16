"""Telegram handlers for the Image Scanner.

An image is untrusted input.  It is size-checked, decoded by Pillow, OCRed in
a worker thread and turned into validated targets.  The selected targets then
start the existing Host Scanner or Subdomain Discovery workflows; the Image
Scanner never contains a second scanner implementation.
"""
from bot.ui.emoji import get as _emoji_get
import asyncio
import logging

from PIL import Image

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import ContextTypes

from bot.middleware.auth_middleware import rate_limit_check
from bot.handlers.scan_ref import new_scan_ref
from database.db import get_db, now_iso
from security.auth import check_scan_access, is_admin
from security.lockdown import is_lockdown_active
from bot.ui import design
from bot.ui.formatting import render
from bot.ui.replies import denied
from bot.keyboards.image_kb import (
    image_cancelled_kb,
    image_history_kb,
    image_menu_kb,
    image_processing_kb,
    image_reports_kb,
    image_result_kb,
    image_results_kb,
    image_roots_kb,
    image_settings_kb,
    image_target_kb,
    image_targets_kb,
    image_upload_kb,
)
from image_scanner import ocr, store, view
from image_scanner.targets import discovery_roots, extraction_summary, extract_targets

logger = logging.getLogger(__name__)

IMAGE_EXTENSIONS = (".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".tif", ".tiff")
IMAGE_MODE = "image_mode"
AUTO_MODE = "image_auto"
BATCH_HOST_LIMIT = 10
BATCH_DISCOVERY_LIMIT = 3


def _nav(parent, label=None):
    from bot.keyboards.user_kb import BACK_SECTION, nav_row as user_nav_row
    return user_nav_row(parent, parent_label=label or BACK_SECTION, include_back=True)


def _back_main():
    from bot.keyboards.user_kb import nav_rows
    return InlineKeyboardMarkup(nav_rows("user:image", include_back=True))


async def _screen(q, text, markup=None):
    from bot.handlers.callbacks import replace_screen
    await replace_screen(q, render(text), markup=markup)


async def _report(q, text, markup=None):
    from bot.handlers.callbacks import replace_report
    await replace_report(q, text, markup=markup)


async def show_image_menu(q, context, tg_id):
    """Render the Image Scanner submenu (caller already checked access)."""
    if context is not None and getattr(context, "user_data", None) is not None:
        context.user_data.pop(IMAGE_MODE, None)
    await _screen(q, view.menu_text(), markup=image_menu_kb())


async def image_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_scan_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    if context is not None and getattr(context, "user_data", None) is not None:
        context.user_data.pop(IMAGE_MODE, None)
    await update.effective_message.reply_text(
        render(view.menu_text()), parse_mode="HTML", reply_markup=image_menu_kb(),
    )


def _file_from_message(message):
    """Return (file_id, filename, mime_type, size) for an image message."""
    photos = getattr(message, "photo", None) or []
    if photos:
        photo = photos[-1]
        return (
            photo.file_id,
            "photo.jpg",
            "image/jpeg",
            int(getattr(photo, "file_size", 0) or 0),
        )
    document = getattr(message, "document", None)
    if document is not None:
        name = str(getattr(document, "file_name", "") or "image")
        mime = str(getattr(document, "mime_type", "") or "")
        if not (mime.startswith("image/") or name.lower().endswith(IMAGE_EXTENSIONS)):
            return None
        return (
            document.file_id,
            name,
            mime or "application/octet-stream",
            int(getattr(document, "file_size", 0) or 0),
        )
    return None


async def image_message_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle a photo or image document sent directly to the bot."""
    message = update.effective_message
    if message is None:
        return
    info = _file_from_message(message)
    if info is None:
        document = getattr(message, "document", None)
        if document is not None:
            await message.reply_text(
                render("\n".join([
                    design.category((_emoji_get('ui.glyph_frame_with_picture_91a642', '🖼️')), "Unsupported File"), "",
                    design.warning("Send a PNG, JPEG, WEBP, BMP, GIF or TIFF image."),
                ])),
                parse_mode="HTML",
            )
        return
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_scan_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    if not await rate_limit_check(tg_id, "image"):
        await denied(update, "Image scan rate limit exceeded. Try again later.",
                     title="Rate Limit")
        return
    file_id, filename, mime_type, declared_size = info
    if declared_size and declared_size > ocr.MAX_BYTES:
        await denied(
            update,
            "Image is too large. Maximum is %d MB." % (ocr.MAX_BYTES // (1024 * 1024)),
            title="Image Too Large",
        )
        return
    try:
        telegram_file = await context.bot.get_file(file_id)
        raw = await telegram_file.download_as_bytearray()
        raw = bytes(raw)
    except Exception as e:
        logger.error("image download failed: %s", e)
        await denied(update, "The image could not be downloaded from Telegram.",
                     title="Image Download Failed")
        return
    if context is not None and getattr(context, "user_data", None) is not None:
        for key in ("scan_mode", "scan_cats", "discovery_mode", IMAGE_MODE):
            context.user_data.pop(key, None)
    await process_image_upload(update, context, tg_id, raw, filename, mime_type)


async def _is_cancelled(scan_id):
    status, cancel_flag = await store.status_of(scan_id)
    if not status:
        return True
    return status in ("CANCELLED", "INTERRUPTED") or bool(cancel_flag)


async def _stage(message, scan_id, percent, stage, filename="image"):
    if await _is_cancelled(scan_id):
        return False
    try:
        await message.edit_text(
            render(view.processing_text(scan_id, filename, percent, stage)),
            parse_mode="HTML",
            reply_markup=image_processing_kb(scan_id),
        )
    except Exception as e:
        logger.debug("image progress edit skipped: %s", e)
    return True


async def _notify_image(scan_id, status, tg_id=None, filename=None):
    try:
        scan = await store.load_scan(scan_id, tg_id) if tg_id else await store.load_scan(scan_id)
        owner = (scan or {}).get("user_telegram_id") or tg_id
        from notifications.centre import notify_image_lifecycle
        await notify_image_lifecycle(
            owner, scan_id, filename or (scan or {}).get("filename"), status,
        )
    except Exception as e:
        logger.debug("image lifecycle notification skipped: %s", e)


async def _finish_cancelled(message, scan_id):
    await store.mark_cancelled(scan_id)
    await _notify_image(scan_id, "CANCELLED")
    scan = await store.load_scan(scan_id)
    try:
        await message.edit_text(
            render(view.cancelled_text(scan or {"image_scan_id": scan_id})),
            parse_mode="HTML", reply_markup=image_cancelled_kb(),
        )
    except Exception as e:
        logger.debug("image cancel screen edit failed: %s", e)


async def _fail_screen(message, scan_id, filename, reason):
    await store.update_scan(
        scan_id, status="FAILED", finished_at=now_iso(),
        error=str(reason)[:500],
    )
    try:
        from bot import evidence as evidence_store
        await evidence_store.update_for_image_scan(
            scan_id, processing_status="FAILED", caption=str(reason)[:300],
            metadata={"error": str(reason)[:300], "filename": filename},
        )
    except Exception:
        pass
    await _notify_image(scan_id, "FAILED", filename=filename)
    try:
        await message.edit_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "Image Scan Failed"), "",
                design.field("Scan reference", scan_id),
                design.field("Image", filename or "image"),
                design.warning(str(reason)[:300]),
                "",
                design.note("No extracted-host report was stored."),
            ])),
            parse_mode="HTML", reply_markup=image_upload_kb(),
        )
    except Exception as e:
        logger.debug("image failure screen edit failed: %s", e)


async def process_image_upload(update, context, tg_id, raw, filename, mime_type):
    """Validate, OCR and store one uploaded image, then show its targets."""
    message = update.effective_message
    scan_id = await store.create_scan(tg_id, filename, mime_type, len(raw))
    # Store the original image as evidence when it fits the evidence storage
    # limit.  The stored file is private and referenced by evidence ID.
    try:
        from bot import evidence as evidence_store
        await evidence_store.save_evidence(
            tg_id, raw, filename, mime_type, image_scan_id=scan_id,
            scan_reference=scan_id, target=filename, category="IMAGE",
            processing_status="PROCESSING",
        )
    except Exception as e:
        logger.debug("image evidence storage skipped: %s", e)
        try:
            from bot import evidence as evidence_store
            await evidence_store.record_metadata_only(
                tg_id, scan_id, filename=filename, mime_type=mime_type,
                size_bytes=len(raw), target=filename, processing_status="PROCESSING",
                metadata={"storage_note": str(e)[:200]},
            )
        except Exception:
            pass
    try:
        progress = await message.reply_text(
            render(view.processing_text(scan_id, filename, 5, "validating the image")),
            parse_mode="HTML", reply_markup=image_processing_kb(scan_id),
        )
    except Exception as e:
        logger.error("image progress message failed: %s", e)
        progress = message

    try:
        if not await _stage(progress, scan_id, 10, "validating the image", filename):
            await _finish_cancelled(progress, scan_id)
            return
        image, meta = await asyncio.to_thread(ocr.validate_image, raw)
        await store.update_scan(
            scan_id, width=meta["width"], height=meta["height"],
            size_bytes=meta["bytes"], mime_type=mime_type or meta["format"],
        )
        if not await _stage(progress, scan_id, 25, "preparing OCR variants", filename):
            await _finish_cancelled(progress, scan_id)
            return
        settings = await store.get_settings(tg_id)
        if not await _stage(progress, scan_id, 40, "running OCR", filename):
            await _finish_cancelled(progress, scan_id)
            return
        lines = await asyncio.to_thread(
            ocr.run_ocr, image, bool(settings.get("top_region", True)),
        )
        if await _is_cancelled(scan_id):
            await _finish_cancelled(progress, scan_id)
            return
        targets = extract_targets([line.as_dict() for line in lines])
        # A rotated phone screenshot can defeat a single orientation pass.
        # Retry only when nothing usable was found, so the normal path pays
        # no extra OCR cost.
        for angle in (90, 180, 270):
            if targets:
                break
            if not await _stage(
                progress, scan_id, 50, "retrying OCR at %d degrees" % angle, filename,
            ):
                await _finish_cancelled(progress, scan_id)
                return
            rotated = image.rotate(angle, expand=True, resample=Image.BICUBIC)
            more = await asyncio.to_thread(
                ocr.run_ocr, rotated, bool(settings.get("top_region", True)),
            )
            lines.extend(more)
            if await _is_cancelled(scan_id):
                await _finish_cancelled(progress, scan_id)
                return
            targets = extract_targets([line.as_dict() for line in lines])
        if not await _stage(progress, scan_id, 65, "extracting host targets", filename):
            await _finish_cancelled(progress, scan_id)
            return
        extracted_text = "\n".join(line.text for line in lines)[:20_000]
        metadata = extraction_summary(targets)
        await store.save_targets(scan_id, targets, metadata)
        status = "COMPLETED" if targets else "NO_TARGETS"
        await store.update_scan(
            scan_id, status=status, extracted_text=extracted_text,
            finished_at=now_iso(), selected_method="EXTRACTION",
        )
        try:
            from bot import evidence as evidence_store
            top_target = targets[0].get("normalized") if targets else filename
            await evidence_store.update_for_image_scan(
                scan_id, target=top_target, processing_status=status,
                metadata={
                    "extracted_text_length": len(extracted_text),
                    "targets": metadata,
                    "filename": filename,
                },
                caption="Extracted %d targets from %s" % (len(targets), filename),
            )
        except Exception as e:
            logger.debug("image evidence metadata update skipped: %s", e)
        await _notify_image(scan_id, status, tg_id=tg_id, filename=filename)
        scan = await store.load_scan(scan_id, tg_id)
        if not await _stage(progress, scan_id, 92, "preparing the target screen", filename):
            await _finish_cancelled(progress, scan_id)
            return
        auto_requested = bool(
            context is not None and getattr(context, "user_data", None) is not None
            and context.user_data.pop(AUTO_MODE, False)
        )
        if auto_requested and targets:
            await _automatic_run(update, context, tg_id, progress, scan)
            return
        try:
            await progress.edit_text(
                render(view.result_text(scan)), parse_mode="HTML",
                reply_markup=image_result_kb(scan),
            )
        except Exception as e:
            logger.debug("image result edit failed: %s", e)
            await message.reply_text(
                render(view.result_text(scan)), parse_mode="HTML",
                reply_markup=image_result_kb(scan),
            )
    except ocr.ImageValidationError as e:
        if await _is_cancelled(scan_id):
            await _finish_cancelled(progress, scan_id)
            return
        await _fail_screen(progress, scan_id, filename, str(e))
    except ocr.OcrUnavailable as e:
        logger.error("image OCR engine unavailable: %s", e)
        if await _is_cancelled(scan_id):
            await _finish_cancelled(progress, scan_id)
            return
        await _fail_screen(
            progress, scan_id, filename,
            "OCR is unavailable on this deployment. The image was not analyzed.",
        )
    except asyncio.CancelledError:
        await _finish_cancelled(progress, scan_id)
        raise
    except Exception:
        logger.exception("image scan failed")
        if await _is_cancelled(scan_id):
            await _finish_cancelled(progress, scan_id)
            return
        await _fail_screen(
            progress, scan_id, filename,
            "The image could not be processed. Try a clearer screenshot.",
        )


def _owned(scan, tg_id):
    return scan is not None and int(scan.get("user_telegram_id") or 0) == int(tg_id)


async def _load_owned(scan_id, tg_id):
    if not store.valid_image_ref(scan_id):
        return None
    scan = await store.load_scan(scan_id)
    return scan if _owned(scan, tg_id) else None


def _number(value):
    try:
        return max(1, int(value))
    except (TypeError, ValueError):
        return 1


def _target(scan, number):
    for item in scan.get("targets") or []:
        if int(item.get("target_number") or 0) == int(number):
            return item
    return None


def _roots_selection(context, scan):
    key = "image_roots:%s" % scan.get("image_scan_id")
    roots = discovery_roots(scan.get("targets") or [])
    selected = context.user_data.get(key) if context is not None else None
    if not isinstance(selected, set):
        selected = set(roots)
    selected = {root for root in selected if root in roots}
    if context is not None and getattr(context, "user_data", None) is not None:
        context.user_data[key] = selected
    return selected


async def _cancel_image(q, tg_id, scan_id=None):
    scan = await _load_owned(scan_id, tg_id) if scan_id else await store.active_scan(tg_id)
    if not scan:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["cancel"], "Cancel Image Scan"), "",
            design.note("No active image scan was found."),
        ]), markup=_back_main())
        return
    if scan.get("status") not in ("RUNNING", "PROCESSING"):
        await _screen(q, "\n".join([
            design.category(design.GLYPH["cancel"], "Cancel Image Scan"), "",
            design.field("Scan reference", scan.get("image_scan_id")),
            design.note("That scan is already %s." % (scan.get("status") or "finished")),
        ]), markup=image_result_kb(scan))
        return
    await store.mark_cancelled(scan["image_scan_id"])
    await _notify_image(scan["image_scan_id"], "CANCELLED", tg_id=tg_id)
    # Cancel any Host Scanner or Discovery operation this image started, too.
    try:
        from bot.services.cancel_service import (
            ACTION_CANCEL_DISCOVERY, ACTION_CANCEL_HOST, request_scan_cancel,
        )
        for link in scan.get("links") or []:
            if link.get("status") != "RUNNING":
                continue
            action = (
                ACTION_CANCEL_DISCOVERY if link.get("kind") == "DISCOVERY"
                else ACTION_CANCEL_HOST
            )
            await request_scan_cancel(link.get("reference"), tg_id, action)
    except Exception as e:
        logger.debug("image child cancel skipped: %s", e)
    await _screen(
        q, view.cancelled_text(scan), markup=image_cancelled_kb(),
    )


async def _show_history(q, tg_id, page=1):
    rows, page, pages, total = await store.history(tg_id, page)
    await _screen(
        q, view.history_text(rows, page, pages, total),
        markup=image_history_kb(rows, page, pages),
    )


async def _show_targets(q, scan, page=1):
    page = _number(page)
    await _screen(
        q, view.targets_text(scan, page), markup=image_targets_kb(scan, page),
    )


async def _show_roots(q, context, scan):
    selected = _roots_selection(context, scan)
    await _screen(
        q, view.roots_text(scan), markup=image_roots_kb(scan, selected),
    )


class _ScanUpdate:
    """The small Update surface the existing scan workflows use."""

    def __init__(self, q):
        self.effective_user = q.from_user
        self.effective_message = q.message
        self.message = q.message


def _batch_status(value):
    """Map one child-scan status to an Image Scanner link state.

    A missing result is not a success: ``run_single_scan`` can return ``None``
    after it has already reported a failed scan, and the Image Scanner must not
    count that as a completed inspection.  A partial host scan stays partial so
    the batch summary does not overstate the evidence.
    """
    status = str(value or "").upper()
    if status in ("CANCELLED", "CANCELED"):
        return "CANCELLED"
    if status in ("FAILED", "ERROR", "INTERRUPTED"):
        return "FAILED"
    if status in ("RUNNING", "PENDING", "STARTED"):
        return "RUNNING"
    if status in ("PARTIAL", "PARTIAL EVIDENCE"):
        return "PARTIAL"
    if status in ("SUCCESS", "COMPLETED", "COMPLETE", "OK", "DONE"):
        return "COMPLETED"
    return "FAILED"


async def _batch_progress(message, scan, index, total, target):
    try:
        await message.edit_text(
            render("\n".join([
                design.category((_emoji_get('ui.glyph_frame_with_picture_91a642', '🖼️')), "Image Scan · Investigation"), "",
                design.field("Scan reference", scan.get("image_scan_id")),
                design.field("Progress", "%d of %d" % (index, total)),
                design.field("Current target", target),
                design.note("Each item runs the existing selected workflow."),
            ])),
            parse_mode="HTML",
            reply_markup=image_processing_kb(scan.get("image_scan_id")),
        )
    except Exception as e:
        logger.debug("batch progress edit skipped: %s", e)


def _batch_summary(scan, lines, status=None):
    emoji = {"COMPLETED": (_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')), "PARTIAL": (_emoji_get('ui.glyph_large_yellow_circle_59425b', '🟡')), "FAILED": (_emoji_get('ui.glyph_cross_mark_dc95ab', '❌')), "CANCELLED": (_emoji_get('ui.glyph_octagonal_sign_dfcd6a', '🛑'))}.get(
        str(status or "").upper(), (_emoji_get('ui.glyph_frame_with_picture_91a642', '🖼️')),
    )
    body = [
        design.category(emoji, "Image Investigation Completed"), "",
        design.field("Scan reference", scan.get("image_scan_id")),
        *(([design.field("Status", status)] if status else [])),
        *lines,
    ]
    links = (scan.get("links") or [])[-10:]
    if links:
        body += ["", design.category((_emoji_get('ui.glyph_link_symbol_02dcd8', '🔗')), "Investigation References")]
        for link in links:
            body.append(design.bullet(
                "%s · %s · %s · %s" % (
                    link.get("kind"), link.get("target") or "-",
                    link.get("reference"), link.get("status"),
                )
            ))
    body += [
        "",
        design.note("The image scan and its investigation references are stored."),
    ]
    return "\n".join(body)


def _batch_kb(scan_id, label=None, remaining=0, remaining_callback=None):
    from bot.keyboards.user_kb import BACK_SUBMENU, nav_rows
    rows = []
    if remaining and remaining_callback:
        rows.append([InlineKeyboardButton(
            "▶️ Continue with %d remaining" % remaining,
            callback_data="%s:%s" % (remaining_callback, scan_id),
        )])
    rows.append([InlineKeyboardButton(
        (_emoji_get('ui.scan_results_4b0589', '📊') + " Scan Results"), callback_data="image:results:%s" % scan_id,
    )])
    rows.extend(nav_rows(
        "image:open:%s" % scan_id, BACK_SUBMENU, include_back=True,
        section_callback="user:image",
    ))
    return InlineKeyboardMarkup(rows)


async def _scan_hosts(q, context, tg_id, scan, targets):
    """Run the existing Host Scanner for selected targets, one at a time."""
    if str(scan.get("status") or "").upper() in ("RUNNING", "PROCESSING"):
        await _screen(q, "\n".join([
            design.category((_emoji_get('ui.glyph_desktop_computer_716bbe', '🖥️')), "Image · Host Scanner"), "",
            design.field("Scan reference", scan.get("image_scan_id")),
            design.warning("An investigation is already running for this image scan."),
            design.note("Cancel it first, or wait for it to finish."),
        ]), markup=InlineKeyboardMarkup([[
            InlineKeyboardButton(
                (_emoji_get('navigation.cancel', '❌') + " Cancel Image Scan"), callback_data="image:cancel:%s" % scan.get("image_scan_id"),
            ),
        ], _nav("image:open:%s" % scan.get("image_scan_id"), label=("%s Back to Submenu" % _emoji_get("navigation.back_submenu", "↩️")))]))
        return
    requested = list(targets or [])
    targets = requested[:BATCH_HOST_LIMIT]
    if not targets:
        await _screen(q, "\n".join([
            design.category((_emoji_get('ui.glyph_desktop_computer_716bbe', '🖥️')), "Image · Host Scanner"), "",
            design.warning("Select at least one extracted target first."),
        ]), markup=image_targets_kb(scan, 1))
        return
    scan_id = scan["image_scan_id"]
    from bot.handlers.callbacks import clear_keyboard
    await clear_keyboard(q)
    await store.update_scan(
        scan_id, status="PROCESSING", selected_method="HOST_SCANNER", cancel_flag=0,
    )
    batch_message = await q.message.reply_text(
        render("\n".join([
            design.category((_emoji_get('ui.glyph_desktop_computer_716bbe', '🖥️')), "Image · Host Scanner"), "",
            design.field("Image scan", scan_id),
            design.field("Selected", len(requested)),
            design.field("This batch", len(targets)),
            design.note("Starting the first existing Host Scanner run."),
        ])),
        parse_mode="HTML",
        reply_markup=image_processing_kb(scan_id),
    )
    fake = _ScanUpdate(q)
    completed = failed = partial = cancelled = 0
    for index, item in enumerate(targets, start=1):
        if await _is_cancelled(scan_id):
            break
        host = item.get("normalized")
        job_id = new_scan_ref()
        await store.link_reference(scan_id, "HOST_SCAN", job_id, host, "RUNNING")
        await _batch_progress(batch_message, scan, index, len(targets), host)
        if await _is_cancelled(scan_id):
            await store.update_link(scan_id, "HOST_SCAN", job_id, "CANCELLED")
            break
        try:
            from bot.handlers.scan_run import run_single_scan
            result = await run_single_scan(
                fake, context, host, "auto", [], job_id=job_id,
            )
            status = _batch_status((result or {}).get("status"))
        except Exception:
            logger.exception("image host scan failed for %s", host)
            status = "FAILED"
            await store.update_link(scan_id, "HOST_SCAN", job_id, status)
            failed += 1
            continue
        await store.update_link(scan_id, "HOST_SCAN", job_id, status)
        if status == "COMPLETED":
            completed += 1
        elif status == "PARTIAL":
            partial += 1
        elif status == "CANCELLED":
            cancelled += 1
        else:
            failed += 1
        if status == "CANCELLED" or await _is_cancelled(scan_id):
            break
    remaining = max(0, len(requested) - len(targets))
    if targets and failed == len(targets):
        final_status = "FAILED"
    elif failed or partial or cancelled or remaining:
        final_status = "PARTIAL"
    else:
        final_status = "COMPLETED"
    if not await _is_cancelled(scan_id):
        await store.update_scan(scan_id, status=final_status, finished_at=now_iso())
        await _notify_image(scan_id, final_status, tg_id=tg_id)
    scan = await store.load_scan(scan_id, tg_id)
    if await _is_cancelled(scan_id):
        try:
            await batch_message.edit_text(
                render(view.cancelled_text(scan)), parse_mode="HTML",
                reply_markup=image_cancelled_kb(),
            )
        except Exception as e:
            logger.debug("batch cancel edit failed: %s", e)
        return
    lines = [
        design.field("Selected targets", len(requested)),
        design.field("Inspected in this batch", len(targets)),
        design.field("Completed", completed),
        design.field("Partial", partial),
        design.field("Failed", failed),
        design.field("Cancelled", cancelled),
        design.field("Remaining beyond limit", remaining),
    ]
    try:
        await batch_message.edit_text(
            render(_batch_summary(scan, lines, final_status)), parse_mode="HTML",
            reply_markup=_batch_kb(
                scan_id, remaining=remaining,
                remaining_callback="image:scanremaining",
            ),
        )
    except Exception as e:
        logger.debug("batch summary edit failed: %s", e)


async def _discover_roots(q, context, tg_id, scan, roots):
    if str(scan.get("status") or "").upper() in ("RUNNING", "PROCESSING"):
        await _screen(q, "\n".join([
            design.category(design.GLYPH["discovery"], "Image · Subdomain Discovery"), "",
            design.field("Scan reference", scan.get("image_scan_id")),
            design.warning("An investigation is already running for this image scan."),
            design.note("Cancel it first, or wait for it to finish."),
        ]), markup=InlineKeyboardMarkup([[
            InlineKeyboardButton(
                (_emoji_get('navigation.cancel', '❌') + " Cancel Image Scan"), callback_data="image:cancel:%s" % scan.get("image_scan_id"),
            ),
        ], _nav("image:open:%s" % scan.get("image_scan_id"), label=("%s Back to Submenu" % _emoji_get("navigation.back_submenu", "↩️")))]))
        return
    requested = list(roots or [])
    roots = requested[:BATCH_DISCOVERY_LIMIT]
    if not roots:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["discovery"], "Image · Subdomain Discovery"), "",
            design.warning("Select at least one public root domain first."),
        ]), markup=image_roots_kb(scan, set()))
        return
    scan_id = scan["image_scan_id"]
    from bot.handlers.callbacks import clear_keyboard
    await clear_keyboard(q)
    await store.update_scan(
        scan_id, status="PROCESSING", selected_method="SUBDOMAIN_DISCOVERY", cancel_flag=0,
    )
    batch_message = await q.message.reply_text(
        render("\n".join([
            design.category(design.GLYPH["discovery"], "Image · Subdomain Discovery"), "",
            design.field("Image scan", scan_id),
            design.field("Selected roots", len(requested)),
            design.field("This batch", len(roots)),
            design.note("Each root starts a separate Subdomain Discovery session."),
        ])),
        parse_mode="HTML",
        reply_markup=image_processing_kb(scan_id),
    )
    fake = _ScanUpdate(q)
    completed = failed = partial = cancelled = 0
    for index, root in enumerate(roots, start=1):
        if await _is_cancelled(scan_id):
            break
        job_id = new_scan_ref()
        await store.link_reference(scan_id, "DISCOVERY", job_id, root, "RUNNING")
        await _batch_progress(batch_message, scan, index, len(roots), root)
        if await _is_cancelled(scan_id):
            await store.update_link(scan_id, "DISCOVERY", job_id, "CANCELLED")
            break
        try:
            from bot.handlers.discover_ops import run_discovery
            await run_discovery(fake, context, root, job_id=job_id)
            row = await (await get_db()).fetchone(
                "SELECT status FROM scan_jobs WHERE job_id=?", (job_id,),
            )
            status = _batch_status((row or {}).get("status")) if row else "FAILED"
        except Exception:
            logger.exception("image discovery failed for %s", root)
            status = "FAILED"
            await store.update_link(scan_id, "DISCOVERY", job_id, status)
            failed += 1
            continue
        await store.update_link(scan_id, "DISCOVERY", job_id, status)
        if status == "COMPLETED":
            completed += 1
        elif status == "PARTIAL":
            partial += 1
        elif status == "CANCELLED":
            cancelled += 1
        else:
            failed += 1
        if status == "CANCELLED" or await _is_cancelled(scan_id):
            break
    remaining = max(0, len(requested) - len(roots))
    if roots and failed == len(roots):
        final_status = "FAILED"
    elif failed or partial or cancelled or remaining:
        final_status = "PARTIAL"
    else:
        final_status = "COMPLETED"
    if not await _is_cancelled(scan_id):
        await store.update_scan(scan_id, status=final_status, finished_at=now_iso())
        await _notify_image(scan_id, final_status, tg_id=tg_id)
    scan = await store.load_scan(scan_id, tg_id)
    if await _is_cancelled(scan_id):
        try:
            await batch_message.edit_text(
                render(view.cancelled_text(scan)), parse_mode="HTML",
                reply_markup=image_cancelled_kb(),
            )
        except Exception as e:
            logger.debug("discovery cancel edit failed: %s", e)
        return
    lines = [
        design.field("Selected roots", len(requested)),
        design.field("Inspected in this batch", len(roots)),
        design.field("Completed", completed),
        design.field("Partial", partial),
        design.field("Failed", failed),
        design.field("Cancelled", cancelled),
        design.field("Remaining beyond limit", remaining),
    ]
    try:
        await batch_message.edit_text(
            render(_batch_summary(scan, lines, final_status)), parse_mode="HTML",
            reply_markup=_batch_kb(
                scan_id, remaining=remaining,
                remaining_callback="image:discoverremaining",
            ),
        )
    except Exception as e:
        logger.debug("discovery summary edit failed: %s", e)


class _AutoQuery:
    """Minimal callback-query surface for an automatic image workflow."""

    def __init__(self, update, message):
        self.from_user = update.effective_user
        self.message = message
        self.data = ""

    async def answer(self):
        return True

    async def edit_message_text(self, *args, **kwargs):
        return await self.message.edit_text(*args, **kwargs)

    async def edit_message_reply_markup(self, reply_markup=None):
        return await self.message.edit_message_reply_markup(reply_markup=reply_markup)


async def _automatic_run(update, context, tg_id, progress, scan):
    """Automatic Image Scan: OCR first, then real investigations, one summary.

    The workflow reuses the existing Host Scanner and Subdomain Discovery
    engines.  It does not repeat OCR and it sends one consolidated completion
    message that reports the real PARTIAL / FAILED / CANCELLED state.
    """
    scan_id = scan["image_scan_id"]
    targets = [t for t in scan.get("targets") or [] if t.get("selected")]
    all_roots = discovery_roots(scan.get("targets") or [])
    batch_targets = targets[:BATCH_HOST_LIMIT]
    batch_roots = all_roots[:BATCH_DISCOVERY_LIMIT]
    remaining = (len(targets) - len(batch_targets)) + (len(all_roots) - len(batch_roots))
    q = _AutoQuery(update, progress)
    from bot.handlers.callbacks import clear_keyboard
    await clear_keyboard(q)
    await store.update_scan(
        scan_id, status="PROCESSING", selected_method="AUTO_INVESTIGATION", cancel_flag=0,
    )
    try:
        batch_message = await progress.reply_text(
            render("\n".join([
                design.category((_emoji_get('ui.glyph_high_voltage_sign_e840bd', '⚡')), "Image Scanner · Automatic Investigation"), "",
                design.field("Scan reference", scan_id),
                design.field("Host targets", len(batch_targets)),
                design.field("Root domains", len(batch_roots)),
                design.note("Running the existing Host Scanner and Subdomain Discovery engines."),
            ])),
            parse_mode="HTML",
            reply_markup=image_processing_kb(scan_id),
        )
    except Exception:
        batch_message = progress
    fake = _ScanUpdate(q)
    completed = partial = failed = cancelled = 0
    total_steps = len(batch_targets) + len(batch_roots)
    step = 0
    for item in batch_targets:
        if await _is_cancelled(scan_id):
            break
        step += 1
        host = item.get("normalized")
        job_id = new_scan_ref()
        await store.link_reference(scan_id, "HOST_SCAN", job_id, host, "RUNNING")
        await _batch_progress(batch_message, scan, step, max(1, total_steps), host)
        try:
            from bot.handlers.scan_run import run_single_scan
            result = await run_single_scan(
                fake, context, host, "auto", [], job_id=job_id,
            )
            status = _batch_status((result or {}).get("status"))
        except Exception:
            logger.exception("automatic image host scan failed for %s", host)
            status = "FAILED"
            await store.update_link(scan_id, "HOST_SCAN", job_id, status)
            failed += 1
            continue
        await store.update_link(scan_id, "HOST_SCAN", job_id, status)
        if status == "COMPLETED":
            completed += 1
        elif status == "PARTIAL":
            partial += 1
        elif status == "CANCELLED":
            cancelled += 1
        else:
            failed += 1
        if status == "CANCELLED" or await _is_cancelled(scan_id):
            break
    for root in batch_roots:
        if await _is_cancelled(scan_id):
            break
        step += 1
        job_id = new_scan_ref()
        await store.link_reference(scan_id, "DISCOVERY", job_id, root, "RUNNING")
        await _batch_progress(batch_message, scan, step, max(1, total_steps), root)
        try:
            from bot.handlers.discover_ops import run_discovery
            await run_discovery(fake, context, root, job_id=job_id)
            row = await (await get_db()).fetchone(
                "SELECT status FROM scan_jobs WHERE job_id=?", (job_id,),
            )
            status = _batch_status((row or {}).get("status")) if row else "FAILED"
        except Exception:
            logger.exception("automatic image discovery failed for %s", root)
            status = "FAILED"
            await store.update_link(scan_id, "DISCOVERY", job_id, status)
            failed += 1
            continue
        await store.update_link(scan_id, "DISCOVERY", job_id, status)
        if status == "COMPLETED":
            completed += 1
        elif status == "PARTIAL":
            partial += 1
        elif status == "CANCELLED":
            cancelled += 1
        else:
            failed += 1
        if status == "CANCELLED" or await _is_cancelled(scan_id):
            break
    if await _is_cancelled(scan_id):
        await store.mark_cancelled(scan_id)
        await _notify_image(scan_id, "CANCELLED", tg_id=tg_id)
        scan = await store.load_scan(scan_id, tg_id)
        try:
            await batch_message.edit_text(
                render(view.cancelled_text(scan)), parse_mode="HTML",
                reply_markup=image_cancelled_kb(),
            )
        except Exception as e:
            logger.debug("automatic cancel edit failed: %s", e)
        return
    if total_steps and failed == total_steps:
        final_status = "FAILED"
    elif failed or partial or cancelled or remaining:
        final_status = "PARTIAL"
    else:
        final_status = "COMPLETED"
    await store.update_scan(scan_id, status=final_status, finished_at=now_iso())
    await _notify_image(scan_id, final_status, tg_id=tg_id)
    scan = await store.load_scan(scan_id, tg_id)
    lines = [
        design.field("Total targets", len(scan.get("targets") or [])),
        design.field("Host targets investigated", len(batch_targets)),
        design.field("Root domains investigated", len(batch_roots)),
        design.field("Successfully investigated", completed),
        design.field("Partial", partial),
        design.field("Failed", failed),
        design.field("Cancelled", cancelled),
        design.field("Remaining", remaining),
    ]
    try:
        await batch_message.edit_text(
            render(_batch_summary(scan, lines, final_status)), parse_mode="HTML",
            reply_markup=InlineKeyboardMarkup([
                [InlineKeyboardButton(
                    (_emoji_get('ui.scan_results_4b0589', '📊') + " Scan Results"), callback_data="image:results:%s" % scan_id,
                )],
                _nav("image:open:%s" % scan_id),
            ]),
        )
    except Exception as e:
        logger.debug("automatic summary edit failed: %s", e)


async def _export(q, tg_id, scan_id, fmt):
    scan = await _load_owned(scan_id, tg_id)
    if not scan:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Image Report Not Available"), "",
            design.warning("That image scan does not belong to this account."),
        ]), markup=_back_main())
        return
    fmt = str(fmt or "txt").lower()
    if fmt not in ("pdf", "txt", "csv", "xlsx"):
        fmt = "txt"
    from bot.report_export import build_image_export
    from bot.user_identity import get_user_identity
    owner = await get_user_identity(scan.get("user_telegram_id") or tg_id)
    doc, filename = await build_image_export(scan, fmt, owner=owner)
    await q.message.reply_document(document=doc, filename=filename)


async def handle_image_callback(q, context, tg_id, data):
    """Route one ``image:`` callback; every action rechecks ownership."""
    parts = str(data or "").split(":")
    action = parts[1] if len(parts) > 1 else ""
    scan_id = parts[2] if len(parts) > 2 else ""
    if action not in ("upload", "auto") and context is not None:
        if getattr(context, "user_data", None) is not None:
            context.user_data.pop(IMAGE_MODE, None)
            context.user_data.pop(AUTO_MODE, None)

    if action in ("upload", "auto"):
        if context is not None and getattr(context, "user_data", None) is not None:
            context.user_data[IMAGE_MODE] = True
            if action == "auto":
                context.user_data[AUTO_MODE] = True
            else:
                context.user_data.pop(AUTO_MODE, None)
        text = view.auto_upload_text() if action == "auto" else view.upload_text()
        await _screen(q, text, markup=image_upload_kb())
        return

    if action == "settings":
        settings = await store.get_settings(tg_id)
        await _screen(
            q, view.settings_text(settings), markup=image_settings_kb(settings),
        )
        return

    if action == "setting":
        settings = await store.get_settings(tg_id)
        if len(parts) > 2 and parts[2] == "topregion":
            settings = await store.set_top_region(tg_id, not settings.get("top_region"))
        await _screen(
            q, view.settings_text(settings), markup=image_settings_kb(settings),
        )
        return

    if action == "history":
        page = 1
        if len(parts) > 3 and parts[2] == "page":
            page = _number(parts[3])
        await _show_history(q, tg_id, page)
        return

    if action in ("host_scanner", "discovery"):
        scan = await store.latest_scan(tg_id)
        if not scan:
            await _screen(q, view.upload_text(), markup=image_upload_kb())
            return
        if action == "host_scanner":
            await _show_targets(q, scan, 1)
        else:
            await _show_roots(q, context, scan)
        return

    if action in ("latest", "results", "reports"):
        scan = None
        if action != "latest" and scan_id and store.valid_image_ref(scan_id):
            scan = await _load_owned(scan_id, tg_id)
        scan = scan or await store.latest_scan(tg_id)
        if not scan:
            await _screen(q, "\n".join([
                design.category((_emoji_get('ui.glyph_frame_with_picture_91a642', '🖼️')), "Image Scanner"), "",
                design.note("No image scan results are stored yet."),
                design.note("Send a screenshot to start one."),
            ]), markup=image_menu_kb())
            return
        if action == "latest":
            await _show_targets(q, scan, 1)
        elif action == "reports":
            await _screen(
                q, view.reports_text(scan),
                markup=image_reports_kb(scan.get("image_scan_id")),
            )
        else:
            await _screen(q, view.results_text(scan), markup=image_results_kb(scan))
        return

    if action == "cancel":
        requested = scan_id if store.valid_image_ref(scan_id) else None
        await _cancel_image(q, tg_id, requested)
        return

    if action == "open":
        scan = await _load_owned(scan_id, tg_id)
        if not scan:
            await _screen(q, "\n".join([
                design.category(design.GLYPH["denied"], "Image Scan Not Available"), "",
                design.warning("That image scan does not belong to this account."),
            ]), markup=_back_main())
            return
        await _screen(q, view.result_text(scan), markup=image_result_kb(scan))
        return

    scan = await _load_owned(scan_id, tg_id)
    if not scan:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Image Scan Not Available"), "",
            design.warning("That image scan does not belong to this account."),
        ]), markup=_back_main())
        return

    if action == "targets":
        await _show_targets(q, scan, parts[3] if len(parts) > 3 else 1)
        return

    if action == "target":
        item = _target(scan, parts[3] if len(parts) > 3 else 0)
        if not item:
            await _show_targets(q, scan, 1)
            return
        await _screen(
            q, view.target_detail_text(scan, item),
            markup=image_target_kb(scan, item),
        )
        return

    if action == "toggle":
        number = parts[3] if len(parts) > 3 else 0
        page = parts[4] if len(parts) > 4 else 1
        selected = await store.toggle_target(scan_id, number)
        if selected is None:
            await _show_targets(q, scan, page)
            return
        scan = await store.load_scan(scan_id, tg_id)
        await _show_targets(q, scan, page)
        return

    if action in ("selectall", "clearselection"):
        await store.select_all(scan_id, action == "selectall")
        scan = await store.load_scan(scan_id, tg_id)
        await _show_targets(q, scan, 1)
        return

    if action == "scanremaining":
        done = {
            link.get("target")
            for link in scan.get("links") or []
            if link.get("kind") == "HOST_SCAN"
            and link.get("status") in ("COMPLETED", "PARTIAL", "FAILED")
        }
        remaining = [
            item for item in scan.get("targets") or []
            if item.get("normalized") not in done
        ]
        await _scan_hosts(q, context, tg_id, scan, remaining)
        return

    if action == "discoverremaining":
        done = {
            link.get("target")
            for link in scan.get("links") or []
            if link.get("kind") == "DISCOVERY"
            and link.get("status") in ("COMPLETED", "PARTIAL", "FAILED")
        }
        remaining = [
            root for root in discovery_roots(scan.get("targets") or [])
            if root not in done
        ]
        await _discover_roots(q, context, tg_id, scan, remaining)
        return

    if action == "roots":
        await _show_roots(q, context, scan)
        return

    if action == "roottoggle":
        index = _number(parts[3]) if len(parts) > 3 else 0
        roots = discovery_roots(scan.get("targets") or [])
        selected = _roots_selection(context, scan)
        if 1 <= index <= len(roots):
            root = roots[index - 1]
            if root in selected:
                selected.discard(root)
            else:
                selected.add(root)
        await _show_roots(q, context, scan)
        return

    if action == "discover":
        selected = _roots_selection(context, scan)
        await _discover_roots(q, context, tg_id, scan, sorted(selected))
        return

    if action == "discoverone":
        item = _target(scan, parts[3] if len(parts) > 3 else 0)
        root = (item or {}).get("root_domain")
        await _discover_roots(q, context, tg_id, scan, [root] if root else [])
        return

    if action == "scanselected":
        selected = [item for item in scan.get("targets") or [] if item.get("selected")]
        await _scan_hosts(q, context, tg_id, scan, selected)
        return

    if action == "scanall":
        await store.select_all(scan_id, True)
        scan = await store.load_scan(scan_id, tg_id)
        await _scan_hosts(q, context, tg_id, scan, scan.get("targets") or [])
        return

    if action == "scanone":
        item = _target(scan, parts[3] if len(parts) > 3 else 0)
        await _scan_hosts(q, context, tg_id, scan, [item] if item else [])
        return

    if action == "report":
        from bot.keyboards.user_kb import nav_rows
        await _report(
            q, view.summary_report(scan),
            markup=InlineKeyboardMarkup(nav_rows(
                "image:open:%s" % scan_id, parent_label=("%s Back to Submenu" % _emoji_get("navigation.back_submenu", "↩️")),
                include_back=True, section_callback="user:image",
            )),
        )
        return

    if action == "export":
        fmt = parts[3] if len(parts) > 3 else "txt"
        if fmt == "menu":
            await _screen(q, "\n".join([
                design.category(_emoji_get('reports.download', '📥'), "Download Image Report"), "",
                design.field("Image scan", scan_id),
                design.note("Choose the export format."),
            ]), markup=InlineKeyboardMarkup([
                [
                    InlineKeyboardButton((_emoji_get('reports.pdf', '📄') + " PDF"), callback_data="image:export:%s:pdf" % scan_id),
                    InlineKeyboardButton((_emoji_get('reports.txt', '📝') + " TXT"), callback_data="image:export:%s:txt" % scan_id),
                ],
                [
                    InlineKeyboardButton((_emoji_get('reports.csv', '📊') + " CSV"), callback_data="image:export:%s:csv" % scan_id),
                    InlineKeyboardButton((_emoji_get('ui.excel_11eb15', '📗') + " Excel XLSX"), callback_data="image:export:%s:xlsx" % scan_id),
                ],
                [InlineKeyboardButton(
                    (_emoji_get('navigation.back', '↩️') + " Back"), callback_data="image:open:%s" % scan_id,
                )],
            ]))
            return
        await _export(q, tg_id, scan_id, fmt)
        return

    await _screen(q, "\n".join([
        design.category(design.GLYPH["warning"], "Unknown Image Action"), "",
        design.note("Return to Image Scanner and choose an action."),
    ]), markup=_back_main())
