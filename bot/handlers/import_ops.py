"""Telegram screens and file intake for the universal import system."""
from bot.ui.emoji import get as _emoji_get
import logging

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import ContextTypes

from bot import importing
from bot.ui import design
from bot.ui.formatting import render
from bot.keyboards.user_kb import (
    BACK_SECTION, BACK_SUBMENU, MAIN_DASHBOARD, nav_row, nav_rows,
)
from bot.middleware.auth_middleware import rate_limit_check
from database.db import get_db

logger = logging.getLogger(__name__)

IMPORT_MODE = "import_mode"


def _import_nav(parent="import:menu"):
    if parent == "import:menu":
        return InlineKeyboardMarkup(nav_rows(
            "import:menu", BACK_SUBMENU, include_back=True,
            section_callback="user:usermenu",
        ))
    return InlineKeyboardMarkup(nav_rows(parent, BACK_SECTION, include_back=True))


def import_menu_kb():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton(
            (_emoji_get('ui.import_hosts_host_scanner_0d78fd', '🖥️') + " Import Hosts for Host Scanner"),
            callback_data="import:module:hosts",
        )],
        [InlineKeyboardButton(
            (_emoji_get('ui.import_domains_subdomain_discovery_4612da', '🔎') + " Import Domains for Subdomain Discovery"),
            callback_data="import:module:discovery",
        )],
        [InlineKeyboardButton(
            (_emoji_get('ui.import_history_ce6ca5', '🗂️') + " Import History"), callback_data="import:history:1",
        )],
        *nav_rows("user:usermenu", BACK_SECTION, include_back=True),
    ])


def import_module_kb(module_key):
    return InlineKeyboardMarkup(nav_rows(
        "import:menu", BACK_SUBMENU, include_back=True,
        section_callback="user:usermenu",
    ))


def import_menu_text():
    rows = [
        design.category((_emoji_get('ui.glyph_inbox_tray_c7c7f3', '📥')), "Import"), "",
        design.note("Import a file or a pasted list. Values are validated before they are stored."),
        design.note("A repeated file is not stored twice for the same account."),
    ]
    return "\n".join(rows)


def import_prompt_text(module_key):
    info = importing.module_definition(module_key) or {}
    return "\n".join([
        design.category((_emoji_get('ui.glyph_inbox_tray_c7c7f3', '📥')), "Import · " + str(info.get("title") or "Data")), "",
        design.field("Module", info.get("title") or "-"),
        design.field("Description", info.get("description") or "-"),
        design.field("Accepted", info.get("accept") or "-"),
        "",
        design.note("Send the file as a Telegram document now."),
        design.note("You can also paste one value per line as a normal message."),
        design.note("Use /cancel to stop without importing."),
    ])


def import_result_text(record):
    items = record.get("items") or []
    title = "Import Complete" if not record.get("reused") else "Import Already Recorded"
    lines = [
        design.category((_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')), title), "",
        design.field("Import reference", record.get("import_id")),
        design.field("Module", record.get("module")),
        design.field("Source", record.get("filename") or record.get("source_format")),
        design.field("Total rows", record.get("total_rows")),
        design.field("Accepted", record.get("accepted_rows")),
        design.field("Rejected", record.get("rejected_rows")),
        design.field("Duplicates", record.get("duplicate_rows")),
    ]
    if record.get("reused"):
        lines.append(design.note(
            "This exact file was already imported for this account. Existing records were kept."
        ))
    accepted = [item for item in items if item.get("validation_status") == "VALID"]
    rejected = [item for item in items if item.get("validation_status") == "REJECTED"]
    if accepted:
        lines += ["", design.category((_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')), "Accepted Values")]
        for item in accepted[:10]:
            lines.append(design.bullet(item.get("normalized_value") or item.get("raw_value")))
        if len(accepted) > 10:
            lines.append(design.note("Showing 10 of %d accepted values." % len(accepted)))
    if rejected:
        lines += ["", design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Rejected Values")]
        for item in rejected[:10]:
            lines.append(design.bullet("%s — %s" % (
                item.get("raw_value") or "-", item.get("validation_message") or "invalid",
            )))
        if len(rejected) > 10:
            lines.append(design.note("Showing 10 of %d rejected values." % len(rejected)))
    return "\n".join(lines)


def import_result_kb(record):
    import_id = record.get("import_id")
    rows = []
    if record.get("accepted_rows"):
        module = importing.key_for_module(record.get("module"))
        if module == "hosts":
            rows.append([InlineKeyboardButton(
                (_emoji_get('ui.scan_imported_hosts_a2f3de', '🚀') + " Scan Imported Hosts"),
                callback_data="import:scan:%s" % import_id,
            )])
        elif module == "discovery":
            rows.append([InlineKeyboardButton(
                (_emoji_get('ui.discover_imported_domains_7b9583', '🔎') + " Discover Imported Domains"),
                callback_data="import:discover:%s" % import_id,
            )])
    rows.append([InlineKeyboardButton(
        (_emoji_get('ui.view_imported_items_368812', '📋') + " View Imported Items"),
        callback_data="import:view:%s:1" % import_id,
    )])
    rows.extend(nav_rows(
        "import:menu", BACK_SUBMENU, include_back=True,
        section_callback="user:usermenu",
    ))
    return InlineKeyboardMarkup(rows)


def import_items_text(record, page=1, per_page=10):
    items = record.get("items") or []
    pages = max(1, (len(items) + per_page - 1) // per_page)
    try:
        page = min(max(1, int(page)), pages)
    except (TypeError, ValueError):
        page = 1
    shown = items[(page - 1) * per_page:page * per_page]
    lines = [
        design.category((_emoji_get('ui.glyph_clipboard_acb0f4', '📋')), "Imported Items"), "",
        design.field("Import reference", record.get("import_id")),
        design.field("Module", record.get("module")),
        design.field("Page", "%d/%d" % (page, pages)),
        "",
    ]
    for item in shown:
        glyph = {
            "VALID": (_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')), "REJECTED": (_emoji_get('ui.glyph_cross_mark_dc95ab', '❌')), "DUPLICATE": (_emoji_get('ui.glyph_large_yellow_circle_59425b', '🟡')),
        }.get(item.get("validation_status"), (_emoji_get('ui.glyph_medium_white_circle_ab075e', '⚪')))
        lines.append(design.bullet("%s %s. %s" % (
            glyph, item.get("item_number"),
            item.get("normalized_value") or item.get("raw_value") or "-",
        )))
        if item.get("validation_status") != "VALID":
            lines.append(design.note("  " + str(item.get("validation_message") or "")))
    return "\n".join(lines), page, pages


def import_history_text(rows, page, pages, total):
    lines = [
        design.category((_emoji_get('ui.glyph_card_index_dividers_e82c39', '🗂️')), "Import History"), "",
        design.field("Imports", "%d · page %d/%d" % (total, page, pages)),
        "",
    ]
    if not rows:
        lines.append(design.note("No imports yet."))
    for row in rows:
        lines.append(design.bullet(
            (_emoji_get('ui.label_80d9ed', '📥') + " %s · %s · %s") % (
                row.get("import_id"), row.get("module"), row.get("status"),
            )
        ))
        lines.append(design.note(
            "  %s · accepted %s · rejected %s · duplicates %s · %s" % (
                row.get("filename") or "-", row.get("accepted_rows") or 0,
                row.get("rejected_rows") or 0, row.get("duplicate_rows") or 0,
                str(row.get("created_at") or "")[:16],
            )
        ))
    return "\n".join(lines)


async def show_import_menu(q, context=None):
    if context is not None and getattr(context, "user_data", None) is not None:
        context.user_data.pop(IMPORT_MODE, None)
    from bot.handlers.callbacks import replace_screen
    await replace_screen(q, render(import_menu_text()), markup=import_menu_kb())


async def show_import_history(q, tg_id, page=1):
    from bot.handlers.callbacks import replace_screen
    rows, page, pages, total = await importing.history(tg_id, page)
    markup_rows = []
    for row in rows[:6]:
        markup_rows.append([InlineKeyboardButton(
            (_emoji_get('ui.label_aa7dbe', '📋') + " %s · %s") % (row.get("import_id"), row.get("module")),
            callback_data="import:view:%s:1" % row.get("import_id"),
        )])
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(
            ("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="import:history:%d" % (page - 1),
        ))
    if page < pages:
        nav.append(InlineKeyboardButton(
            ("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="import:history:%d" % (page + 1),
        ))
    if nav:
        markup_rows.append(nav)
    markup_rows.extend(nav_rows(
        "import:menu", BACK_SUBMENU, include_back=True,
        section_callback="user:usermenu",
    ))
    await replace_screen(
        q, render(import_history_text(rows, page, pages, total)),
        markup=InlineKeyboardMarkup(markup_rows),
    )


async def show_import_record(q, record):
    from bot.handlers.callbacks import replace_screen
    await replace_screen(
        q, render(import_result_text(record)), markup=import_result_kb(record),
    )


async def handle_import_callback(q, context, tg_id, data):
    from bot.handlers.callbacks import replace_screen, page_message
    parts = str(data or "").split(":")
    action = parts[1] if len(parts) > 1 else "menu"
    if action == "menu":
        if context is not None and getattr(context, "user_data", None) is not None:
            context.user_data.pop("import_pending", None)
        await show_import_menu(q, context)
        return
    if action == "confirm":
        pending = ((context.user_data or {}) if context is not None else {}).get("import_pending")
        if not pending:
            await page_message(
                q, "No Import Pending",
                [design.warning("Submit an import file or pasted list first.")],
                markup=_import_nav(), emoji=design.GLYPH["warning"],
            )
            return
        from security.auth import check_scan_access
        allowed, reason = await check_scan_access(tg_id)
        if not allowed:
            await page_message(
                q, "Access Not Allowed",
                [design.warning("Access not allowed: %s" % reason)],
                markup=_import_nav(), emoji=design.GLYPH["denied"],
            )
            return
        context.user_data.pop("import_pending", None)
        try:
            record = await importing.run_import(
                tg_id, pending["module_key"], pending["filename"], pending["raw"],
            )
        except importing.ImportValidationError as e:
            await page_message(
                q, "Import Failed", [design.warning(str(e))],
                markup=_import_nav(), emoji=design.GLYPH["bad"],
            )
            return
        await replace_screen(
            q, render(import_result_text(record)), markup=import_result_kb(record),
        )
        return
    if action == "module":
        module_key = importing.key_for_module(parts[2] if len(parts) > 2 else "")
        if not importing.module_definition(module_key):
            await page_message(
                q, "Import Type Not Found",
                [design.warning("That import type is not supported.")],
                markup=_import_nav(), emoji=design.GLYPH["warning"],
            )
            return
        if context is not None and getattr(context, "user_data", None) is not None:
            for key in ("scan_mode", "scan_cats", "discovery_mode", "image_mode"):
                context.user_data.pop(key, None)
            context.user_data.pop("import_pending", None)
            context.user_data[IMPORT_MODE] = module_key
        await replace_screen(
            q, render(import_prompt_text(module_key)),
            markup=import_module_kb(module_key),
        )
        return
    if action == "history":
        try:
            page = int(parts[2]) if len(parts) > 2 else 1
        except (TypeError, ValueError):
            page = 1
        await show_import_history(q, tg_id, page)
        return
    import_id = parts[2] if len(parts) > 2 else ""
    record = await importing.load_record(import_id, tg_id)
    if not record:
        await page_message(
            q, "Import Not Found",
            [design.warning("That import does not belong to this account or no longer exists.")],
            markup=_import_nav(), emoji=design.GLYPH["denied"],
        )
        return
    if action == "view":
        try:
            page = int(parts[3]) if len(parts) > 3 else 1
        except (TypeError, ValueError):
            page = 1
        text, page, pages = import_items_text(record, page)
        rows = []
        if pages > 1:
            nav = []
            if page > 1:
                nav.append(InlineKeyboardButton(
                    ("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="import:view:%s:%d" % (import_id, page - 1),
                ))
            if page < pages:
                nav.append(InlineKeyboardButton(
                    ("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="import:view:%s:%d" % (import_id, page + 1),
                ))
            rows.append(nav)
        rows.extend(nav_rows(
            "import:history:1", BACK_SUBMENU, include_back=True,
            section_callback="user:usermenu",
        ))
        await replace_screen(q, render(text), markup=InlineKeyboardMarkup(rows))
        return
    if action in ("scan", "discover"):
        targets, record = await importing.accepted_targets(import_id, tg_id)
        if not targets:
            await page_message(
                q, "No Accepted Values",
                [design.warning("This import has no valid targets to use.")],
                markup=import_result_kb(record), emoji=design.GLYPH["warning"],
            )
            return
        module = importing.key_for_module(record.get("module"))
        if action == "scan" and module != "hosts":
            await page_message(
                q, "Import Type Mismatch",
                [design.warning("This import contains domains, not Host Scanner targets.")],
                markup=import_result_kb(record), emoji=design.GLYPH["denied"],
            )
            return
        if action == "discover" and module != "discovery":
            await page_message(
                q, "Import Type Mismatch",
                [design.warning("This import contains scanner targets, not discovery domains.")],
                markup=import_result_kb(record), emoji=design.GLYPH["denied"],
            )
            return
        if not await rate_limit_check(tg_id, "import"):
            await page_message(
                q, "Rate Limit",
                [design.warning("Rate limit exceeded. Try again later.")],
                markup=import_result_kb(record), emoji=design.GLYPH["warning"],
            )
            return
        await importing.mark_used(import_id, tg_id)
        if action == "scan":
            from bot.handlers.commands import scan_targets
            fake = type("ImportUpdate", (), {
                "effective_user": q.from_user,
                "effective_message": q.message,
                "message": q.message,
            })()
            await scan_targets(fake, context, targets)
        else:
            from bot.handlers.discover_ops import run_discovery
            fake = type("ImportUpdate", (), {
                "effective_user": q.from_user,
                "effective_message": q.message,
                "message": q.message,
            })()
            for target in targets[:10]:
                await run_discovery(fake, context, target)
        return
    await show_import_record(q, record)


def import_preview_text(preview):
    lines = [
        design.category((_emoji_get('ui.glyph_inbox_tray_c7c7f3', '📥')), "Import Preview"), "",
        design.field("Import type", preview.get("module") or "-"),
        design.field("Source", preview.get("filename") or "pasted text"),
        design.field("Total submitted", preview.get("total_rows", 0)),
        design.field("Accepted", preview.get("accepted_rows", 0)),
        design.field("Rejected", preview.get("rejected_rows", 0)),
        design.field("Invalid entries", preview.get("rejected_rows", 0)),
        design.field("Duplicates", preview.get("duplicate_rows", 0)),
        "",
    ]
    if preview.get("reused"):
        lines.append(design.note(
            "This exact file was already imported for this account. "
            "Confirming reuses the existing import record."
        ))
        lines.append("")
    items = preview.get("items") or []
    rejected = [i for i in items if i.get("validation_status") == "REJECTED"]
    duplicates = [i for i in items if i.get("validation_status") == "DUPLICATE"]
    accepted = [i for i in items if i.get("validation_status") == "VALID"]
    if accepted:
        lines.append(design.category((_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')), "Accepted Sample"))
        for item in accepted[:8]:
            lines.append(design.bullet(item.get("normalized_value") or item.get("raw_value")))
        if len(accepted) > 8:
            lines.append(design.note("Showing 8 of %d accepted values." % len(accepted)))
        lines.append("")
    if rejected:
        lines.append(design.category((_emoji_get('ui.glyph_cross_mark_dc95ab', '❌')), "Rejected Values"))
        for item in rejected[:8]:
            lines.append(design.bullet("%s — %s" % (
                item.get("raw_value") or "-",
                item.get("validation_message") or "invalid",
            )))
        if len(rejected) > 8:
            lines.append(design.note("Showing 8 of %d rejected values." % len(rejected)))
        lines.append("")
    if duplicates:
        lines.append(design.category((_emoji_get('ui.glyph_large_yellow_circle_59425b', '🟡')), "Duplicate Values"))
        for item in duplicates[:8]:
            lines.append(design.bullet(item.get("normalized_value") or item.get("raw_value")))
        lines.append("")
    lines.append(design.note("Nothing is stored until you confirm this import."))
    return "\n".join(lines)


async def _finish_import(update, context, tg_id, module_key, filename, raw):
    from bot.ui.formatting import render
    from bot.handlers.callbacks import replace_screen
    try:
        preview = await importing.preview_import(tg_id, module_key, filename, raw)
        if context is not None and getattr(context, "user_data", None) is not None:
            context.user_data["import_pending"] = {
                "module_key": module_key, "filename": filename, "raw": raw,
            }
        markup = InlineKeyboardMarkup([
            [InlineKeyboardButton(
                (_emoji_get('ui.confirm_import_total_accepted_a1d69d', '✅') + " Confirm Import (%d total · %d accepted)") % (
                    preview.get("total_rows", 0), preview.get("accepted_rows", 0),
                ), callback_data="import:confirm",
            )],
            [InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="import:menu")],
            *nav_rows("import:menu", BACK_SECTION, include_back=True),
        ])
        await update.effective_message.reply_text(
            render(import_preview_text(preview)), parse_mode="HTML", reply_markup=markup,
        )
        return
    except importing.ImportValidationError as e:
        await update.effective_message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "Import Failed"), "",
                design.warning(str(e)),
            ])), parse_mode="HTML", reply_markup=import_menu_kb(),
        )
        return
    except Exception as e:
        logger.exception("import preview failed: %s", e)
        await update.effective_message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "Import Failed"), "",
                design.warning("The import preview could not be completed."), "",
                design.note("Nothing was stored. Try again."),
            ])), parse_mode="HTML", reply_markup=import_menu_kb(),
        )


async def import_message_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle a .txt/.csv document while an import prompt is armed."""
    user_data = getattr(context, "user_data", None)
    module_key = (user_data or {}).get(IMPORT_MODE)
    if not module_key:
        return
    message = update.effective_message
    document = getattr(message, "document", None)
    if document is None:
        return
    user_data.pop(IMPORT_MODE, None)
    tg_id = update.effective_user.id
    from security.auth import check_scan_access
    allowed, reason = await check_scan_access(tg_id)
    if not allowed:
        await message.reply_text(
            (_emoji_get('ui.access_not_allowed_81a42b', '⛔') + " Access not allowed: %s") % reason, reply_markup=import_menu_kb(),
        )
        return
    if int(getattr(document, "file_size", 0) or 0) > importing.MAX_FILE_BYTES:
        await message.reply_text(
            (_emoji_get('ui.file_too_large_maximum_kb_78754c', '⚠️') + " The file is too large. Maximum is %d KB.") % (importing.MAX_FILE_BYTES // 1024),
            reply_markup=import_menu_kb(),
        )
        return
    try:
        telegram_file = await context.bot.get_file(document.file_id)
        raw = bytes(await telegram_file.download_as_bytearray())
    except Exception as e:
        logger.error("import download failed: %s", e)
        await message.reply_text(
            (_emoji_get('ui.file_could_not_downloaded_telegram_009bb1', '⚠️') + " The file could not be downloaded from Telegram. Try again."),
            reply_markup=import_menu_kb(),
        )
        return
    await _finish_import(
        update, context, tg_id, module_key,
        getattr(document, "file_name", None) or "import.txt", raw,
    )


async def import_text_handler(update, context, text):
    """Handle a pasted list while an import prompt is armed."""
    user_data = getattr(context, "user_data", None)
    module_key = (user_data or {}).pop(IMPORT_MODE, None)
    if not module_key:
        return False
    tg_id = update.effective_user.id
    from security.auth import check_scan_access
    allowed, reason = await check_scan_access(tg_id)
    if not allowed:
        await update.effective_message.reply_text(
            (_emoji_get('ui.access_not_allowed_81a42b', '⛔') + " Access not allowed: %s") % reason, reply_markup=import_menu_kb(),
        )
        return True
    await _finish_import(
        update, context, tg_id, module_key, "pasted text",
        str(text or "").encode("utf-8"),
    )
    return True


async def import_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    from security.auth import check_scan_access
    allowed, reason = await check_scan_access(tg_id)
    if not allowed:
        await update.effective_message.reply_text(
            (_emoji_get('ui.access_not_allowed_81a42b', '⛔') + " Access not allowed: %s") % reason, reply_markup=import_menu_kb(),
        )
        return
    await update.effective_message.reply_text(
        render(import_menu_text()), parse_mode="HTML", reply_markup=import_menu_kb(),
    )
