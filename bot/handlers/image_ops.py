"""Telegram handlers for the Image Scanner.

An image is untrusted input.  It is size-checked, decoded by Pillow, OCRed in
a worker thread and turned into validated targets.  The selected targets then
start the existing Host Scanner or Subdomain Discovery workflows; the Image
Scanner never contains a second scanner implementation.
"""
from bot.ui.emoji import get as _emoji_get
import asyncio
import logging
import time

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


def _back_main():
    from bot.keyboards.user_kb import nav_rows
    return InlineKeyboardMarkup(nav_rows("user:image", include_back=True))


async def _screen(q, text, markup=None):
    from bot.handlers.callbacks import replace_screen
    await replace_screen(q, render(text), markup=markup)


async def _report(q, text, markup=None):
    from bot.handlers.callbacks import replace_report
    await replace_report(q, text, markup=markup)


async def _has_latest_scan(tg_id):
    """Return True when the account has any stored Image Scanner scan."""
    try:
        return bool(await store.latest_scan(tg_id))
    except Exception as e:
        logger.debug("image latest scan probe failed: %s", e)
        return False


def _user_data(context):
    """Return the mutable user-data dict, or None when unavailable."""
    data = getattr(context, "user_data", None) if context is not None else None
    return data if isinstance(data, dict) else None


def _pending_key(kind, scan_id):
    return "image_pending_%s:%s" % (kind, scan_id)


def _store_pending(context, kind, scan_id, values):
    data = _user_data(context)
    if data is None:
        return
    key = _pending_key(kind, scan_id)
    if values:
        data[key] = list(values)
    else:
        data.pop(key, None)


def _peek_pending(context, kind, scan_id):
    data = _user_data(context)
    if data is None:
        return []
    value = data.get(_pending_key(kind, scan_id), [])
    return list(value) if isinstance(value, (list, tuple, set)) else []


def _pop_pending(context, kind, scan_id):
    data = _user_data(context)
    if data is None:
        return []
    value = data.pop(_pending_key(kind, scan_id), [])
    return list(value) if isinstance(value, (list, tuple, set)) else []


def _safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _busy_text(scan, title):
    return "\n".join([
        design.category(design.GLYPH["warning"], title), "",
        design.field("Scan reference", scan.get("image_scan_id")),
        design.warning("An investigation is already running for this image scan."),
        design.note("Cancel it first, or wait for it to finish."),
    ])


def _busy_markup(scan):
    scan_id = scan.get("image_scan_id")
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton(
                (_emoji_get('navigation.cancel', '❌') + " Cancel Image Scan"),
                callback_data="image:cancel:%s" % scan_id,
            ),
            InlineKeyboardButton(
                (_emoji_get('navigation.back', '↩️') + " Back to Image Scanner"),
                callback_data="user:image",
            ),
        ],
        [InlineKeyboardButton(
            (_emoji_get('navigation.dashboard', '🏠') + " Main Dashboard"),
            callback_data="user:menu",
        )],
    ])


async def show_image_menu(q, context, tg_id):
    """Render the one canonical Image Scanner menu (access already checked)."""
    if context is not None and getattr(context, "user_data", None) is not None:
        context.user_data.pop(IMAGE_MODE, None)
    has_scan = await _has_latest_scan(tg_id)
    await _screen(q, view.menu_text(), markup=image_menu_kb(has_scan=has_scan))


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
    has_scan = await _has_latest_scan(tg_id)
    await update.effective_message.reply_text(
        render(view.menu_text()), parse_mode="HTML",
        reply_markup=image_menu_kb(has_scan=has_scan),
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
    except Exception as e:
        logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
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
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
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
            # A rotated screenshot has no browser bar at the top edge, so the
            # retry runs the full-image pass only (no address-bar crop).
            more = await asyncio.to_thread(
                ocr.run_ocr, rotated, False,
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
    return (
        scan is not None
        and _safe_int(scan.get("user_telegram_id"), 0) == _safe_int(tg_id, 0)
    )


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
    wanted = _safe_int(number, 0)
    if wanted <= 0:
        return None
    for item in scan.get("targets") or []:
        if _safe_int(item.get("target_number"), 0) == wanted:
            return item
    return None


def _roots_selection(context, scan, selected_only=True):
    key = "image_roots:%s" % scan.get("image_scan_id")
    targets = scan.get("targets") or []
    roots = discovery_roots(targets)
    applicable = roots
    if selected_only:
        chosen = [item for item in targets if item.get("selected")]
        if chosen:
            applicable = discovery_roots(chosen)
    data = _user_data(context)
    selected = data.get(key) if data is not None else None
    if not isinstance(selected, set):
        selected = set(applicable)
    selected = {root for root in selected if root in applicable}
    if data is not None:
        data[key] = selected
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


async def _batch_progress(message, scan, index, total, target,
                          operation="In progress", started=None, counts=None):
    counts = counts or {}
    elapsed = int(time.monotonic() - started) if started is not None else 0
    try:
        await message.edit_text(
            render("\n".join([
                design.category((_emoji_get('ui.glyph_frame_with_picture_91a642', '🖼️')), "Image Scan · Investigation"), "",
                design.field("Scan reference", scan.get("image_scan_id")),
                design.field("Current operation", operation),
                design.field("Progress", "%d of %d" % (index - 1, total)),
                design.field("Current target", target),
                design.field("Completed operations", counts.get("completed", index - 1)),
                design.field("Failed operations", counts.get("failed", 0)),
                design.field("Elapsed time", "%ds" % elapsed),
                design.field("Completion status", "RUNNING"),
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


def _batch_kb(scan_id, remaining=0, remaining_callback=None):
    results = InlineKeyboardButton(
        (_emoji_get('ui.scan_results_4b0589', '📊') + " Scan Results"),
        callback_data="image:results:%s" % scan_id,
    )
    rows = []
    if remaining and remaining_callback:
        rows.append([
            InlineKeyboardButton(
                "▶️ Continue with %d remaining" % remaining,
                callback_data="%s:%s" % (remaining_callback, scan_id),
            ),
            results,
        ])
    else:
        rows.append([results])
    rows.append([
        InlineKeyboardButton(
            (_emoji_get('navigation.back', '↩️') + " Back to Image Scanner"),
            callback_data="user:image",
        ),
        InlineKeyboardButton(
            (_emoji_get('navigation.dashboard', '🏠') + " Main Dashboard"),
            callback_data="user:menu",
        ),
    ])
    return InlineKeyboardMarkup(rows)


async def _scan_hosts(q, context, tg_id, scan, targets):
    """Run the existing Host Scanner for selected targets, one at a time."""
    if str(scan.get("status") or "").upper() in ("RUNNING", "PROCESSING"):
        await _screen(
            q, _busy_text(scan, "Image · Host Scanner"),
            markup=_busy_markup(scan),
        )
        return
    requested = list(targets or [])
    targets = requested[:BATCH_HOST_LIMIT]
    scan_id = scan.get("image_scan_id")
    if not targets:
        await _screen(q, "\n".join([
            design.category((_emoji_get('ui.glyph_desktop_computer_716bbe', '🖥️')), "Image · Host Scanner"), "",
            design.warning("Select at least one extracted target first."),
        ]), markup=image_targets_kb(scan, 1))
        return
    from bot.handlers.callbacks import clear_keyboard
    await clear_keyboard(q)
    await store.update_scan(
        scan_id, status="PROCESSING", selected_method="HOST_SCANNER", cancel_flag=0,
    )
    try:
        batch_message = await q.message.edit_text(
            render("\n".join([
                design.category((_emoji_get('ui.glyph_desktop_computer_716bbe', '🖥️')), "Image · Host Scanner"), "",
                design.field("Image scan", scan_id),
                design.field("Selected", len(requested)),
                *([design.field("This batch", len(targets))] if len(requested) > BATCH_HOST_LIMIT else []),
                design.note("Starting the existing Host Scanner runs."),
            ])),
            parse_mode="HTML",
            reply_markup=image_processing_kb(scan_id),
        )
    except Exception:
        batch_message = await q.message.reply_text(
            render("\n".join([
                design.category((_emoji_get('ui.glyph_desktop_computer_716bbe', '🖥️')), "Image · Host Scanner"), "",
                design.field("Image scan", scan_id),
                design.field("Selected", len(requested)),
                *([design.field("This batch", len(targets))] if len(requested) > BATCH_HOST_LIMIT else []),
                design.note("Starting the existing Host Scanner runs."),
            ])),
            parse_mode="HTML",
            reply_markup=image_processing_kb(scan_id),
        )
    fake = _ScanUpdate(q)
    completed = failed = partial = cancelled = 0
    processed = 0
    started = time.monotonic()
    for index, item in enumerate(targets, start=1):
        if await _is_cancelled(scan_id):
            break
        host = item.get("normalized")
        job_id = new_scan_ref()
        await store.link_reference(scan_id, "HOST_SCAN", job_id, host, "RUNNING")
        await _batch_progress(
            batch_message, scan, index, len(targets), host,
            operation="Host Scanner", started=started,
            counts={"completed": completed + partial, "failed": failed},
        )
        if await _is_cancelled(scan_id):
            await store.update_link(scan_id, "HOST_SCAN", job_id, "CANCELLED")
            break
        try:
            from bot.handlers.scan_run import run_single_scan
            result = await run_single_scan(
                fake, context, host, "auto", [], job_id=job_id,
                image_origin={
                    "image_scan_id": scan_id,
                    "back_callback": "user:image",
                },
            )
            status = _batch_status((result or {}).get("status"))
        except Exception:
            logger.exception("image host scan failed for %s", host)
            status = "FAILED"
            await store.update_link(scan_id, "HOST_SCAN", job_id, status)
            failed += 1
            processed = index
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
        processed = index
        if status == "CANCELLED" or await _is_cancelled(scan_id):
            break
    pending_items = requested[processed:]
    remaining = len(pending_items)
    _store_pending(
        context, "hosts", scan_id,
        [item.get("target_number") for item in pending_items],
    )
    unprocessed = max(0, len(targets) - processed)
    if targets and failed == len(targets) and not remaining:
        final_status = "FAILED"
    elif failed or partial or cancelled or remaining:
        final_status = "PARTIAL"
    else:
        final_status = "COMPLETED"
    if not await _is_cancelled(scan_id):
        await store.update_scan(scan_id, status=final_status, finished_at=now_iso())
        await _notify_image(scan_id, final_status, tg_id=tg_id)
    scan = await store.load_scan(scan_id, tg_id) or {"image_scan_id": scan_id}
    if await _is_cancelled(scan_id):
        try:
            await batch_message.edit_text(
                render(view.cancelled_text(scan)), parse_mode="HTML",
                reply_markup=image_cancelled_kb(),
            )
        except Exception as e:
            logger.debug("batch cancel edit failed: %s", e)
        return
    roots_count = len({item.get("root_domain") for item in requested if item.get("root_domain")})
    lines = [
        design.field("Roots", roots_count),
        design.field("Selected targets", len(requested)),
        design.field("Inspected in this batch", len(targets)),
        design.field("Completed", completed),
        design.field("Partial", partial),
        design.field("Failed", failed),
        design.field("Cancelled", cancelled),
        design.field("Unprocessed", unprocessed),
        design.field("Remaining", remaining),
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
        await _screen(
            q, _busy_text(scan, "Image · Subdomain Discovery"),
            markup=_busy_markup(scan),
        )
        return
    requested = list(roots or [])
    roots = requested[:BATCH_DISCOVERY_LIMIT]
    scan_id = scan.get("image_scan_id")
    if not roots:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["discovery"], "Image · Subdomain Discovery"), "",
            design.warning("Select at least one public root domain first."),
        ]), markup=image_roots_kb(scan, set()))
        return
    from bot.handlers.callbacks import clear_keyboard
    await clear_keyboard(q)
    await store.update_scan(
        scan_id, status="PROCESSING", selected_method="SUBDOMAIN_DISCOVERY", cancel_flag=0,
    )
    try:
        batch_message = await q.message.edit_text(
            render("\n".join([
                design.category(design.GLYPH["discovery"], "Image · Subdomain Discovery"), "",
                design.field("Image scan", scan_id),
                design.field("Selected roots", len(requested)),
                *([design.field("This batch", len(roots))] if len(requested) > BATCH_DISCOVERY_LIMIT else []),
                design.note("Each root starts a separate Subdomain Discovery session."),
            ])),
            parse_mode="HTML",
            reply_markup=image_processing_kb(scan_id),
        )
    except Exception:
        batch_message = await q.message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["discovery"], "Image · Subdomain Discovery"), "",
                design.field("Image scan", scan_id),
                design.field("Selected roots", len(requested)),
                *([design.field("This batch", len(roots))] if len(requested) > BATCH_DISCOVERY_LIMIT else []),
                design.note("Each root starts a separate Subdomain Discovery session."),
            ])),
            parse_mode="HTML",
            reply_markup=image_processing_kb(scan_id),
        )
    fake = _ScanUpdate(q)
    completed = failed = partial = cancelled = 0
    processed = 0
    started = time.monotonic()
    for index, root in enumerate(roots, start=1):
        if await _is_cancelled(scan_id):
            break
        job_id = new_scan_ref()
        await store.link_reference(scan_id, "DISCOVERY", job_id, root, "RUNNING")
        await _batch_progress(
            batch_message, scan, index, len(roots), root,
            operation="Subdomain Discovery", started=started,
            counts={"completed": completed + partial, "failed": failed},
        )
        if await _is_cancelled(scan_id):
            await store.update_link(scan_id, "DISCOVERY", job_id, "CANCELLED")
            break
        try:
            from bot.handlers.discover_ops import run_discovery
            user_data = _user_data(context)
            if user_data is not None:
                user_data["discovery_origin:%s" % job_id] = {
                    "origin": "image",
                    "image_scan_id": scan_id,
                    "back_callback": "user:image",
                }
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
            processed = index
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
        processed = index
        if status == "CANCELLED" or await _is_cancelled(scan_id):
            break
    pending_roots = requested[processed:]
    remaining = len(pending_roots)
    _store_pending(context, "roots", scan_id, pending_roots)
    unprocessed = max(0, len(roots) - processed)
    if roots and failed == len(roots) and not remaining:
        final_status = "FAILED"
    elif failed or partial or cancelled or remaining:
        final_status = "PARTIAL"
    else:
        final_status = "COMPLETED"
    if not await _is_cancelled(scan_id):
        await store.update_scan(scan_id, status=final_status, finished_at=now_iso())
        await _notify_image(scan_id, final_status, tg_id=tg_id)
    scan = await store.load_scan(scan_id, tg_id) or {"image_scan_id": scan_id}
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
        design.field("Roots", len(requested)),
        design.field("Selected roots", len(requested)),
        design.field("Inspected in this batch", len(roots)),
        design.field("Completed", completed),
        design.field("Partial", partial),
        design.field("Failed", failed),
        design.field("Cancelled", cancelled),
        design.field("Unprocessed", unprocessed),
        design.field("Remaining", remaining),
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


async def _automatic_run(update, context, tg_id, progress, scan,
                         hosts=None, roots=None, continuation=False):
    """Automatic Image Scan: OCR first, then real investigations, one summary.

    Selection rule: host targets are the individually selected targets.  Root
    domains are derived only from those selected targets.  A continuation uses
    the stored pending queues, so completed work is never repeated.
    """
    scan_id = scan["image_scan_id"]
    if str(scan.get("status") or "").upper() in ("RUNNING", "PROCESSING"):
        await _screen(
            _AutoQuery(update, progress), _busy_text(scan, "Image Scanner · Automatic Investigation"),
            markup=_busy_markup(scan),
        )
        return
    all_targets = list(scan.get("targets") or [])
    if hosts is None:
        requested_targets = [t for t in all_targets if t.get("selected")]
    else:
        wanted = {_safe_int(number, 0) for number in hosts}
        requested_targets = [
            t for t in all_targets
            if _safe_int(t.get("target_number"), 0) in wanted
        ]
    valid_roots = discovery_roots(all_targets)
    if roots is None:
        requested_roots = discovery_roots(requested_targets)
    else:
        requested_roots = [root for root in roots if root in valid_roots]
    batch_targets = requested_targets[:BATCH_HOST_LIMIT]
    batch_roots = requested_roots[:BATCH_DISCOVERY_LIMIT]
    _store_pending(
        context, "hosts", scan_id,
        [t.get("target_number") for t in requested_targets[len(batch_targets):]],
    )
    _store_pending(context, "roots", scan_id, requested_roots[len(batch_roots):])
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
    processed_hosts = 0
    processed_roots = 0
    started = time.monotonic()
    for item in batch_targets:
        if await _is_cancelled(scan_id):
            break
        step += 1
        host = item.get("normalized")
        job_id = new_scan_ref()
        await store.link_reference(scan_id, "HOST_SCAN", job_id, host, "RUNNING")
        await _batch_progress(
            batch_message, scan, step, max(1, total_steps), host,
            operation="Host Scanner", started=started,
            counts={"completed": completed + partial, "failed": failed},
        )
        try:
            from bot.handlers.scan_run import run_single_scan
            result = await run_single_scan(
                fake, context, host, "auto", [], job_id=job_id,
                image_origin={
                    "image_scan_id": scan_id,
                    "back_callback": "user:image",
                },
            )
            status = _batch_status((result or {}).get("status"))
        except Exception:
            logger.exception("automatic image host scan failed for %s", host)
            status = "FAILED"
            await store.update_link(scan_id, "HOST_SCAN", job_id, status)
            failed += 1
            processed_hosts += 1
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
        processed_hosts += 1
        if status == "CANCELLED" or await _is_cancelled(scan_id):
            break
    for root in batch_roots:
        if await _is_cancelled(scan_id):
            break
        step += 1
        job_id = new_scan_ref()
        await store.link_reference(scan_id, "DISCOVERY", job_id, root, "RUNNING")
        await _batch_progress(
            batch_message, scan, step, max(1, total_steps), root,
            operation="Subdomain Discovery", started=started,
            counts={"completed": completed + partial, "failed": failed},
        )
        try:
            from bot.handlers.discover_ops import run_discovery
            user_data = _user_data(context)
            if user_data is not None:
                user_data["discovery_origin:%s" % job_id] = {
                    "origin": "image",
                    "image_scan_id": scan_id,
                    "back_callback": "user:image",
                }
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
            processed_roots += 1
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
        processed_roots += 1
        if status == "CANCELLED" or await _is_cancelled(scan_id):
            break
    pending_hosts = requested_targets[processed_hosts:]
    pending_roots = requested_roots[processed_roots:]
    remaining_hosts = len(pending_hosts)
    remaining_roots = len(pending_roots)
    remaining = remaining_hosts + remaining_roots
    _store_pending(
        context, "hosts", scan_id,
        [t.get("target_number") for t in pending_hosts],
    )
    _store_pending(context, "roots", scan_id, pending_roots)
    unprocessed = (
        max(0, len(batch_targets) - processed_hosts)
        + max(0, len(batch_roots) - processed_roots)
    )
    if await _is_cancelled(scan_id):
        await store.mark_cancelled(scan_id)
        await _notify_image(scan_id, "CANCELLED", tg_id=tg_id)
        scan = await store.load_scan(scan_id, tg_id) or {"image_scan_id": scan_id}
        try:
            await batch_message.edit_text(
                render(view.cancelled_text(scan)), parse_mode="HTML",
                reply_markup=image_cancelled_kb(),
            )
        except Exception as e:
            logger.debug("automatic cancel edit failed: %s", e)
        return
    if total_steps and failed == total_steps and not remaining:
        final_status = "FAILED"
    elif failed or partial or cancelled or remaining:
        final_status = "PARTIAL"
    else:
        final_status = "COMPLETED"
    await store.update_scan(scan_id, status=final_status, finished_at=now_iso())
    await _notify_image(scan_id, final_status, tg_id=tg_id)
    scan = await store.load_scan(scan_id, tg_id) or {"image_scan_id": scan_id}
    lines = [
        design.field("Total targets", len(all_targets)),
        design.field("Selected targets", len(requested_targets)),
        design.field("Host targets investigated", len(batch_targets)),
        design.field("Root domains investigated", len(batch_roots)),
        design.field("Successfully investigated", completed),
        design.field("Partial", partial),
        design.field("Failed", failed),
        design.field("Cancelled", cancelled),
        design.field("Unprocessed", unprocessed),
        design.field("Remaining hosts", remaining_hosts),
        design.field("Remaining roots", remaining_roots),
        design.field("Remaining total", remaining),
    ]
    rows = []
    if remaining:
        rows.append([
            InlineKeyboardButton(
                "▶️ Continue with %d remaining" % remaining,
                callback_data="image:autocontinue:%s" % scan_id,
            ),
            InlineKeyboardButton(
                (_emoji_get('ui.scan_results_4b0589', '📊') + " Scan Results"),
                callback_data="image:results:%s" % scan_id,
            ),
        ])
    else:
        rows.append([
            InlineKeyboardButton(
                (_emoji_get('ui.scan_results_4b0589', '📊') + " Scan Results"),
                callback_data="image:results:%s" % scan_id,
            ),
            InlineKeyboardButton(
                (_emoji_get('navigation.back', '↩️') + " Back to Image Scanner"),
                callback_data="user:image",
            ),
        ])
    if remaining:
        rows.append([
            InlineKeyboardButton(
                (_emoji_get('navigation.back', '↩️') + " Back to Image Scanner"),
                callback_data="user:image",
            ),
            InlineKeyboardButton(
                (_emoji_get('navigation.dashboard', '🏠') + " Main Dashboard"),
                callback_data="user:menu",
            ),
        ])
    else:
        rows.append([InlineKeyboardButton(
            (_emoji_get('navigation.dashboard', '🏠') + " Main Dashboard"),
            callback_data="user:menu",
        )])
    try:
        await batch_message.edit_text(
            render(_batch_summary(scan, lines, final_status)), parse_mode="HTML",
            reply_markup=InlineKeyboardMarkup(rows),
        )
    except Exception as e:
        logger.debug("automatic summary edit failed: %s", e)


async def _automatic_continue(q, context, tg_id, scan_id):
    """Continue an automatic scan from its stored pending queues."""
    scan = await _load_owned(scan_id, tg_id) if store.valid_image_ref(scan_id) else None
    if not scan:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Image Scan Not Available"), "",
            design.warning("That image scan does not belong to this account."),
        ]), markup=_back_main())
        return
    if str(scan.get("status") or "").upper() in ("RUNNING", "PROCESSING"):
        await _screen(
            q, _busy_text(scan, "Image Scanner · Automatic Investigation"),
            markup=_busy_markup(scan),
        )
        return
    hosts = _peek_pending(context, "hosts", scan_id)
    roots = _peek_pending(context, "roots", scan_id)
    if not hosts and not roots:
        await _screen(q, view.result_text(scan), markup=image_result_kb(scan))
        return
    update = type("AutoContinueUpdate", (), {
        "effective_user": q.from_user,
        "effective_message": q.message,
    })()
    await _automatic_run(
        update, context, tg_id, q.message, scan,
        hosts=hosts, roots=roots, continuation=True,
    )


async def _export(q, tg_id, scan_id, fmt):
    scan = await _load_owned(scan_id, tg_id)
    if not scan:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Image Report Not Available"), "",
            design.warning("That image scan does not belong to this account."),
        ]), markup=_back_main())
        return
    fmt = str(fmt or "pdf").lower()
    if fmt not in ("pdf", "csv", "xlsx"):
        fmt = "pdf"
    from bot.report_export import build_image_export
    from bot.user_identity import get_user_identity
    owner = await get_user_identity(scan.get("user_telegram_id") or tg_id)
    try:
        doc, filename = await build_image_export(scan, fmt, owner=owner)
        if not doc:
            raise ValueError("the report file was empty")
    except Exception as e:
        logger.exception("image export build failed")
        await _screen(q, "\n".join([
            design.category("❌", "Image Report Download Failed"), "",
            design.field("Scan reference", scan_id),
            design.field("Format", fmt.upper()),
            design.warning("The report file could not be created."),
            design.note("Try again later, or choose another format."),
        ]), markup=image_reports_kb(scan_id))
        return
    try:
        from bot.ui.delivery import send_document_with_controls
        sent = await send_document_with_controls(
            q.message, doc, filename,
            controls=image_reports_kb(scan_id),
            info_text="\n".join([
                design.category("📥", "Image Report Download"),
                design.field("Scan reference", scan_id),
                design.field("Format", fmt.upper()),
                design.field("File", filename),
                design.note("The report document follows this notification with controls attached."),
            ]),
        )
    except Exception as e:
        logger.exception("image export delivery failed")
        sent = None
        await _screen(q, "\n".join([
            design.category("❌", "Image Report Download Failed"), "",
            design.field("Scan reference", scan_id),
            design.field("Format", fmt.upper()),
            design.field("File", filename),
            design.warning("Telegram did not accept the file."),
            design.note("Try again, or choose another format."),
        ]), markup=image_reports_kb(scan_id))
        return
    if not sent:
        await _screen(q, "\n".join([
            design.category("❌", "Image Report Download Failed"), "",
            design.field("Scan reference", scan_id),
            design.field("File", filename),
            design.warning("Telegram did not confirm the delivery."),
        ]), markup=image_reports_kb(scan_id))
        return
    # Confirmation is sent only after Telegram accepted the document.  If the
    # confirmation itself fails, the file was still delivered.
    try:
        await q.message.reply_text(
            render("\n".join([
                design.category("✅", "Image Report Download Sent"), "",
                design.field("File", filename),
                design.field("Format", fmt.upper()),
                design.field("Scan reference", scan_id),
                design.note("Telegram accepted the document."),
            ])),
            parse_mode="HTML",
        )
    except Exception:
        logger.exception("image export confirmation failed after delivery")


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
        if action != "latest" and scan_id:
            scan = await _load_owned(scan_id, tg_id) if store.valid_image_ref(scan_id) else None
            if not scan:
                await _screen(q, "\n".join([
                    design.category(design.GLYPH["denied"], "Image Scan Not Available"), "",
                    design.warning("That image scan does not belong to this account."),
                ]), markup=_back_main())
                return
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
        if not store.valid_image_ref(scan_id):
            await _screen(q, "\n".join([
                design.category(design.GLYPH["denied"], "Image Scan Not Available"), "",
                design.warning("That image scan reference is not valid."),
            ]), markup=_back_main())
            return
        await _cancel_image(q, tg_id, scan_id)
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
        number = _safe_int(parts[3] if len(parts) > 3 else 0, 0)
        page = max(1, _safe_int(parts[4] if len(parts) > 4 else 1, 1))
        if number <= 0:
            await _show_targets(q, scan, 1)
            return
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

    if action == "autocontinue":
        await _automatic_continue(q, context, tg_id, scan_id)
        return

    if action == "scanremaining":
        if str(scan.get("status") or "").upper() in ("RUNNING", "PROCESSING"):
            await _screen(
                q, _busy_text(scan, "Image · Host Scanner"),
                markup=_busy_markup(scan),
            )
            return
        queue = _peek_pending(context, "hosts", scan_id)
        if queue:
            nums = {_safe_int(number, 0) for number in queue}
            nums.discard(0)
            remaining = [
                item for item in scan.get("targets") or []
                if _safe_int(item.get("target_number"), 0) in nums
            ]
            if remaining:
                _pop_pending(context, "hosts", scan_id)
                await _scan_hosts(q, context, tg_id, scan, remaining)
                return
            _pop_pending(context, "hosts", scan_id)
        if not queue or not remaining:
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
        if str(scan.get("status") or "").upper() in ("RUNNING", "PROCESSING"):
            await _screen(
                q, _busy_text(scan, "Image · Subdomain Discovery"),
                markup=_busy_markup(scan),
            )
            return
        queue = _peek_pending(context, "roots", scan_id)
        if queue:
            remaining = list(queue)
            _pop_pending(context, "roots", scan_id)
            await _discover_roots(q, context, tg_id, scan, remaining)
            return
        if not queue:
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
        selected_roots = sorted(_roots_selection(context, scan))
        if selected_roots:
            # Use the selected extracted targets directly: identify their root
            # domains and start discovery without asking for a hostname again.
            await _discover_roots(q, context, tg_id, scan, selected_roots)
        else:
            await _show_roots(q, context, scan)
        return

    if action == "roottoggle":
        index = _safe_int(parts[3] if len(parts) > 3 else 0, 0)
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
        # Scan All scans every extracted target once.  It never rewrites the
        # user's individual selection.
        await _scan_hosts(q, context, tg_id, scan, scan.get("targets") or [])
        return

    if action == "scanone":
        item = _target(scan, parts[3] if len(parts) > 3 else 0)
        await _scan_hosts(q, context, tg_id, scan, [item] if item else [])
        return

    if action == "report":
        await _report(
            q, view.summary_report(scan),
            markup=InlineKeyboardMarkup([
                [InlineKeyboardButton(
                    (_emoji_get('reports.generate', '📄') + " Back to Image Reports"),
                    callback_data="image:reports:%s" % scan_id,
                )],
                [
                    InlineKeyboardButton(
                        (_emoji_get('navigation.back', '↩️') + " Back to Image Scanner"),
                        callback_data="user:image",
                    ),
                    InlineKeyboardButton(
                        (_emoji_get('navigation.dashboard', '🏠') + " Main Dashboard"),
                        callback_data="user:menu",
                    ),
                ],
            ]),
        )
        return

    if action == "export":
        fmt = parts[3] if len(parts) > 3 else "pdf"
        if fmt == "menu":
            await _screen(q, "\n".join([
                design.category(_emoji_get('reports.download', '📥'), "Download Image Report"), "",
                design.field("Image scan", scan_id),
                design.note("Choose the export format."),
            ]), markup=InlineKeyboardMarkup([
                [
                    InlineKeyboardButton((_emoji_get('reports.pdf', '📄') + " PDF"), callback_data="image:export:%s:pdf" % scan_id),
                    InlineKeyboardButton((_emoji_get('reports.csv', '📊') + " CSV"), callback_data="image:export:%s:csv" % scan_id),
                ],
                [InlineKeyboardButton((_emoji_get('ui.excel_11eb15', '📗') + " Excel XLSX"), callback_data="image:export:%s:xlsx" % scan_id)],
                [InlineKeyboardButton(
                    (_emoji_get('reports.generate', '📄') + " Back to Image Reports"), callback_data="image:reports:%s" % scan_id,
                )],
            ]))
            return
        await _export(q, tg_id, scan_id, fmt)
        return

    await _screen(q, "\n".join([
        design.category(design.GLYPH["warning"], "Unknown Image Action"), "",
        design.note("Return to Image Scanner and choose an action."),
    ]), markup=_back_main())
