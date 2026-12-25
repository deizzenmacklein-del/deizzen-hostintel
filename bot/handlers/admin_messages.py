"""Administrator-to-user messages and report/document delivery.

Administrators select a registered user, then send text, a document or one of
that user's generated reports with an explanatory message.  Every delivery is
recorded with the real administrator, recipient and Telegram result.
"""
from bot.ui.emoji import get as _emoji_get
import logging
import uuid

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    ConversationHandler,
    MessageHandler,
    filters,
)

from bot.report_export import build_image_export, build_scan_export
from bot.ui import design
from bot.ui.formatting import render
from bot.user_identity import get_user_identity
from bot.keyboards.admin_kb import back_to_admin_menu
from bot.keyboards.user_kb import (
    BACK_SUBMENU, MAIN_DASHBOARD, nav_row, nav_rows,
)
from database.db import get_db, now_iso
from security.auth import has_permission, is_admin, PERM_USER_MGMT

logger = logging.getLogger(__name__)

WAIT_TEXT = 1
WAIT_DOCUMENT = 2
WAIT_REPORT_CAPTION = 3
WAIT_SEARCH = 4
TARGET_KEY = "admin_msg_target"
REF_KEY = "admin_msg_ref"


async def can_message_users(tg_id):
    return await is_admin(tg_id) and await has_permission(tg_id, PERM_USER_MGMT)


def _new_delivery_id():
    return "MSG-" + uuid.uuid4().hex[:12]


async def record_delivery(admin_id, recipient_id, message_text=None,
                          document_name=None, document_type=None,
                          scan_reference=None, status="PENDING",
                          telegram_message_id=None, error=None,
                          document_file_id=None, attempts=1):
    delivery_id = _new_delivery_id()
    now = now_iso()
    db = await get_db()
    row = {
        "delivery_id": delivery_id,
        "admin_telegram_id": admin_id,
        "recipient_telegram_id": recipient_id,
        "message_text": (str(message_text or "")[:3500] or None),
        "document_name": (str(document_name or "")[:240] or None),
        "document_type": (str(document_type or "")[:60] or None),
        "scan_reference": (str(scan_reference or "")[:120] or None),
        "status": status,
        "telegram_message_id": telegram_message_id,
        "error": (str(error or "")[:400] or None),
        "attempts": attempts,
        "document_file_id": (str(document_file_id)[:300] if document_file_id else None),
        "created_at": now,
        "delivered_at": now if status == "DELIVERED" else None,
    }
    await db.insert("admin_messages", row)
    return row


async def update_delivery(delivery_id, status, telegram_message_id=None,
                          error=None, attempts=None):
    db = await get_db()
    data = {
        "status": status,
        "telegram_message_id": telegram_message_id,
        "error": (str(error)[:400] if error else None),
    }
    if status == "DELIVERED":
        data["delivered_at"] = now_iso()
    if attempts is not None:
        data["attempts"] = int(attempts)
    await db.update("admin_messages", data, "delivery_id=?", (delivery_id,))
    return delivery_id


async def search_users(query, limit=20):
    """Find registered users by username, display name or Telegram ID."""
    text = str(query or "").strip().lstrip("@")
    db = await get_db()
    if not text:
        return await db.fetchall(
            "SELECT telegram_id, username, display_name, state, created_at "
            "FROM users ORDER BY id DESC LIMIT ?", (limit,),
        )
    like = "%" + text + "%"
    return await db.fetchall(
        "SELECT telegram_id, username, display_name, state, created_at "
        "FROM users WHERE CAST(telegram_id AS TEXT) LIKE ? "
        "OR username LIKE ? OR display_name LIKE ? ORDER BY id DESC LIMIT ?",
        (like, like, like, limit),
    )


async def delivery_history(page=1, per_page=10, status=None):
    """Paginated admin-to-user delivery records, newest first."""
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    where = ""
    params = []
    if status:
        where = " WHERE m.status=?"
        params.append(str(status).upper())
    count = await db.fetchone(
        "SELECT COUNT(*) c FROM admin_messages m" + where, tuple(params),
    )
    total = int((count or {}).get("c") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT m.*, r.username AS recipient_username, "
        "r.display_name AS recipient_name, s.username AS admin_username, "
        "s.display_name AS admin_name FROM admin_messages m "
        "LEFT JOIN users r ON r.telegram_id=m.recipient_telegram_id "
        "LEFT JOIN users s ON s.telegram_id=m.admin_telegram_id" + where +
        " ORDER BY m.id DESC LIMIT ? OFFSET ?",
        tuple(params) + (per_page, (page - 1) * per_page),
    )
    return rows, page, pages, total, status


async def _notify_recipient(recipient_id, delivery_id, subject, detail):
    try:
        from notifications.centre import SYSTEM, add
        await add(
            recipient_id, SYSTEM, "admin_message", subject=subject,
            detail=detail, dedupe_key="admin_message:%s" % delivery_id,
        )
    except Exception as e:
        logger.debug("admin message notification skipped: %s", e)


async def deliver_text(bot, admin_id, recipient_id, text):
    body = str(text or "").strip()
    if not body:
        raise ValueError("Message text is required.")
    row = await record_delivery(admin_id, recipient_id, message_text=body)
    delivery_id = row["delivery_id"]
    sent = (
        (_emoji_get('ui.message_deizzen_hostintel_administrator_n_1959c3', '📩') + " Message from the DEIZZEN HOSTINTEL administrator\n\n")
        + body
        + ("\n\n" + _emoji_get('ui.powered_deizzen_001_30ab6b', '⚡') + " POWERED BY DEIZZEN 001")
    )
    try:
        message = await bot.send_message(chat_id=recipient_id, text=sent[:4096])
        message_id = getattr(message, "message_id", None)
        await update_delivery(
            delivery_id, "DELIVERED", telegram_message_id=message_id,
        )
        await _notify_recipient(
            recipient_id, delivery_id, "Message from the administrator", body[:240],
        )
        return {"ok": True, "delivery_id": delivery_id, "message_id": message_id}
    except Exception as e:
        await update_delivery(delivery_id, "FAILED", error=e)
        return {"ok": False, "delivery_id": delivery_id, "error": str(e)[:300]}


async def deliver_document(bot, admin_id, recipient_id, document,
                           caption="", is_photo=False):
    caption = str(caption or "").strip()[:1000]
    file_name = "photo.jpg" if is_photo else (
        getattr(document, "file_name", None) or "document"
    )
    row = await record_delivery(
        admin_id, recipient_id, message_text=caption,
        document_name=file_name, document_type="PHOTO" if is_photo else "DOCUMENT",
        document_file_id=getattr(document, "file_id", None),
    )
    delivery_id = row["delivery_id"]
    final_caption = (
        (caption + "\n\n" if caption else "")
        + (_emoji_get('ui.deizzen_hostintel_powered_deizzen_001_248c01', '⚡') + " DEIZZEN HOSTINTEL · POWERED BY DEIZZEN 001")
    )[:1024]
    try:
        if is_photo:
            message = await bot.send_photo(
                chat_id=recipient_id, photo=document.file_id, caption=final_caption,
            )
        else:
            message = await bot.send_document(
                chat_id=recipient_id, document=document.file_id,
                caption=final_caption,
            )
        message_id = getattr(message, "message_id", None)
        await update_delivery(
            delivery_id, "DELIVERED", telegram_message_id=message_id,
        )
        await _notify_recipient(
            recipient_id, delivery_id, "Document from the administrator",
            "%s%s" % (file_name, (" — " + caption) if caption else ""),
        )
        return {"ok": True, "delivery_id": delivery_id, "message_id": message_id}
    except Exception as e:
        await update_delivery(delivery_id, "FAILED", error=e)
        return {"ok": False, "delivery_id": delivery_id, "error": str(e)[:300]}


async def _load_report(target_id, reference):
    ref = str(reference or "")
    if ref.startswith("IMG-"):
        from image_scanner import store
        scan = await store.load_scan(ref, target_id)
        if not scan:
            return None, None, "image scan"
        owner = await get_user_identity(target_id)
        doc, filename = await build_image_export(scan, "pdf", owner=owner)
        return doc, filename, "image scan"
    db = await get_db()
    row = await db.fetchone(
        "SELECT job_id, scan_type, target, status FROM scan_jobs "
        "WHERE job_id=? AND user_telegram_id=?",
        (ref, target_id),
    )
    if not row:
        return None, None, "scan"
    owner = await get_user_identity(target_id)
    built = await build_scan_export(ref, "pdf", owner=owner)
    if not built:
        return None, None, "scan report"
    doc, filename, _text = built
    return doc, filename, str(row.get("scan_type") or "scan")


async def deliver_report(bot, admin_id, recipient_id, reference, caption=""):
    caption = str(caption or "").strip()[:1000]
    doc, filename, report_type = await _load_report(recipient_id, reference)
    if doc is None:
        return {
            "ok": False, "error": "The selected report is not available for this user.",
        }
    row = await record_delivery(
        admin_id, recipient_id, message_text=caption,
        document_name=filename, document_type="REPORT",
        scan_reference=reference,
    )
    delivery_id = row["delivery_id"]
    final_caption = (
        (caption + "\n\n" if caption else "")
        + (_emoji_get('reports.generate', '📄') + " DEIZZEN HOSTINTEL report · " + _emoji_get('ui.powered_deizzen_001_30ab6b', '⚡') + " POWERED BY DEIZZEN 001")
    )[:1024]
    try:
        message = await bot.send_document(
            chat_id=recipient_id, document=doc, filename=filename,
            caption=final_caption,
        )
        message_id = getattr(message, "message_id", None)
        await update_delivery(
            delivery_id, "DELIVERED", telegram_message_id=message_id,
        )
        await _notify_recipient(
            recipient_id, delivery_id, "Report delivered",
            "%s%s" % (filename, (" — " + caption) if caption else ""),
        )
        return {
            "ok": True, "delivery_id": delivery_id, "filename": filename,
            "report_type": report_type, "message_id": message_id,
        }
    except Exception as e:
        await update_delivery(delivery_id, "FAILED", error=e)
        return {"ok": False, "delivery_id": delivery_id, "error": str(e)[:300]}


def _user_label(row):
    username = str(row.get("username") or "").strip().lstrip("@")
    name = str(row.get("display_name") or "").strip()
    if username:
        return "@%s" % username
    if name:
        return name[:28]
    return "ID %s" % row.get("telegram_id")


async def show_admin_message_home(q, tg_id, page=1):
    from bot.handlers.callbacks import replace_screen
    db = await get_db()
    per_page = 10
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    count = await db.fetchone("SELECT COUNT(*) c FROM users")
    total = int((count or {}).get("c") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    users = await db.fetchall(
        "SELECT telegram_id, username, display_name, state, created_at "
        "FROM users ORDER BY id DESC LIMIT ? OFFSET ?",
        (per_page, (page - 1) * per_page),
    )
    deliveries = await db.fetchall(
        "SELECT delivery_id, recipient_telegram_id, status, document_name, "
        "created_at FROM admin_messages ORDER BY id DESC LIMIT 5",
    )
    lines = [
        design.admin_signature("Message Users")[0],
        design.ADMIN_RULE,
        design.display("MESSAGE USERS"),
        "",
        design.field("Users", "%d · page %d/%d" % (total, page, pages)),
        design.note("Select a registered user to send a message, document or report."),
    ]
    buttons = []
    for row in users:
        glyph, _word = design.status_word(row.get("state"))
        buttons.append([InlineKeyboardButton(
            (_emoji_get('ui.label_e095ad', '✉️') + " %s · %s · %s") % (
                _user_label(row), row.get("telegram_id"), row.get("state"),
            ),
            callback_data="admin:msg:user:%s" % row.get("telegram_id"),
        )])
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(
            ("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="admin:message:page:%d" % (page - 1),
        ))
    if page < pages:
        nav.append(InlineKeyboardButton(
            ("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="admin:message:page:%d" % (page + 1),
        ))
    if nav:
        buttons.append(nav)
    if deliveries:
        lines += ["", design.category((_emoji_get('ui.glyph_incoming_envelope_3bebbb', '📨')), "Recent Deliveries")]
        for row in deliveries:
            glyph, _ = design.status_word(row.get("status"))
            lines.append(design.bullet("%s %s → %s%s · %s" % (
                glyph, row.get("delivery_id"), row.get("recipient_telegram_id"),
                (" · " + row.get("document_name")) if row.get("document_name") else "",
                str(row.get("created_at") or "")[:16],
            )))
    buttons.append([
        InlineKeyboardButton((_emoji_get('users.search', '🔍') + " Search Users"), callback_data="admin:msg:search"),
        InlineKeyboardButton((_emoji_get('ui.delivery_history_e5e572', '📜') + " Delivery History"), callback_data="admin:msg:history"),
    ])
    buttons.extend(back_to_admin_menu().inline_keyboard)
    await replace_screen(
        q, render("\n".join(lines)), markup=InlineKeyboardMarkup(buttons),
    )


async def show_admin_user_message_menu(q, tg_id, target_id):
    from bot.handlers.callbacks import replace_screen, page_message
    db = await get_db()
    target = await db.fetchone(
        "SELECT telegram_id, username, display_name, state, created_at, "
        "last_activity FROM users WHERE telegram_id=?", (target_id,),
    )
    if not target:
        await page_message(
            q, "User Not Found",
            [design.warning("No registered account with that Telegram ID.")],
            markup=back_to_admin_menu(), emoji=design.GLYPH["denied"],
        )
        return
    lines = [
        design.admin_signature("Message User")[0],
        design.ADMIN_RULE,
        design.display("MESSAGE USER"),
        "",
        design.field("Telegram ID", target.get("telegram_id")),
        design.field("Username", "@%s" % target.get("username") if target.get("username") else "-"),
        design.field("Display name", target.get("display_name") or "-"),
        design.field("Account state", target.get("state")),
        design.field("Registered", str(target.get("created_at") or "-")[:16]),
        "",
        design.note("Choose a message type. Delivery is recorded and reported back."),
    ]
    markup = InlineKeyboardMarkup([
        [InlineKeyboardButton(
            (_emoji_get('ui.send_message_08a184', '✉️') + " Send Message"), callback_data="admin:msg:compose:%s" % target_id,
        )],
        [InlineKeyboardButton(
            (_emoji_get('ui.send_document_059dc8', '📎') + " Send Document"), callback_data="admin:msg:document:%s" % target_id,
        )],
        [InlineKeyboardButton(
            (_emoji_get('reports.generate', '📄') + " Send Report"), callback_data="admin:msg:reports:%s" % target_id,
        )],
        *nav_rows(
            "admin:message", BACK_SUBMENU, include_back=True,
            dashboard="admin:menu", section_callback="admin:menu",
        ),
    ])
    await replace_screen(q, render("\n".join(lines)), markup=markup)


async def show_admin_user_reports(q, tg_id, target_id):
    from bot.handlers.callbacks import replace_screen
    db = await get_db()
    target = await db.fetchone(
        "SELECT telegram_id, username FROM users WHERE telegram_id=?", (target_id,),
    )
    scan_rows = await db.fetchall(
        "SELECT job_id, scan_type, target, status, created_at FROM scan_jobs "
        "WHERE user_telegram_id=? AND status='COMPLETED' ORDER BY id DESC LIMIT 10",
        (target_id,),
    )
    image_rows = await db.fetchall(
        "SELECT image_scan_id, filename, status, created_at FROM image_scans "
        "WHERE user_telegram_id=? AND status IN ('COMPLETED','PARTIAL') "
        "ORDER BY id DESC LIMIT 10", (target_id,),
    )
    lines = [
        design.admin_signature("Send Report")[0],
        design.ADMIN_RULE,
        design.display("SEND REPORT"),
        "",
        design.field("User", "@%s" % target.get("username") if target and target.get("username") else target_id),
        design.note("Select a report. You can add an explanatory message before delivery."),
        "",
    ]
    buttons = []
    for row in scan_rows:
        lines.append(design.bullet((_emoji_get('ui.label_18a2c7', '📄') + " %s · %s · %s") % (
            row.get("job_id"), row.get("scan_type"), row.get("target"),
        )))
        buttons.append([InlineKeyboardButton(
            (_emoji_get('ui.label_4d775e', '📄') + " %s · %s") % (row.get("job_id"), str(row.get("target"))[:24]),
            callback_data="admin:msg:sendreport:%s:%s" % (target_id, row.get("job_id")),
        )])
    for row in image_rows:
        lines.append(design.bullet((_emoji_get('ui.label_ae69e8', '🖼️') + " %s · %s · %s") % (
            row.get("image_scan_id"), row.get("filename"), row.get("status"),
        )))
        buttons.append([InlineKeyboardButton(
            (_emoji_get('ui.label_aa21b5', '🖼️') + " %s · %s") % (row.get("image_scan_id"), str(row.get("filename"))[:20]),
            callback_data="admin:msg:sendreport:%s:%s" % (target_id, row.get("image_scan_id")),
        )])
    if not scan_rows and not image_rows:
        lines.append(design.note("This user has no completed reports yet."))
    buttons.extend(nav_rows(
        "admin:msg:user:%s" % target_id, BACK_SUBMENU, include_back=True,
        dashboard="admin:menu", section_callback="admin:message",
    ))
    await replace_screen(q, render("\n".join(lines)), markup=InlineKeyboardMarkup(buttons))


def _identity_from_row(row, prefix=""):
    username = str(row.get(prefix + "username") or "").strip().lstrip("@")
    name = str(row.get(prefix + "display_name") or row.get(prefix + "name") or "").strip()
    if username and name:
        return "@%s (%s)" % (username, name[:30])
    if username:
        return "@" + username
    if name:
        return name[:34]
    return "-"


async def show_admin_search_prompt(q):
    from bot.handlers.callbacks import replace_screen
    lines = [
        design.admin_signature("Search Users")[0],
        design.ADMIN_RULE,
        design.display("SEARCH USERS"),
        "",
        design.note("Send a username, display name or Telegram ID to search."),
        design.note("Send /cancel to stop."),
    ]
    await replace_screen(
        q, render("\n".join(lines)),
        markup=InlineKeyboardMarkup([
            [InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:msg:cancel")],
            *nav_rows(
                "admin:message", BACK_SUBMENU, include_back=True,
                dashboard="admin:menu", section_callback="admin:menu",
            ),
        ]),
    )


async def show_admin_search_results(q, query):
    from bot.handlers.callbacks import replace_screen
    rows = await search_users(query)
    lines = [
        design.admin_signature("User Search")[0],
        design.ADMIN_RULE,
        design.display("USER SEARCH"),
        "",
        design.field("Search", query or "all users"),
        design.field("Matches", len(rows)),
        "",
    ]
    buttons = []
    for row in rows:
        glyph, _ = design.status_word(row.get("state"))
        lines.append(design.bullet("%s %s · %s · %s" % (
            glyph, _user_label(row), row.get("telegram_id"), row.get("state"),
        )))
        buttons.append([InlineKeyboardButton(
            (_emoji_get('ui.label_e095ad', '✉️') + " %s · %s · %s") % (
                _user_label(row), row.get("telegram_id"), row.get("state"),
            ),
            callback_data="admin:msg:user:%s" % row.get("telegram_id"),
        )])
    if not rows:
        lines.append(design.note("No registered user matches that search."))
    buttons.append([
        InlineKeyboardButton((_emoji_get('users.search', '🔍') + " Search Again"), callback_data="admin:msg:search"),
        InlineKeyboardButton((_emoji_get('ui.all_users_55ebf4', '✉️') + " All Users"), callback_data="admin:message"),
    ])
    buttons.extend(back_to_admin_menu().inline_keyboard)
    await replace_screen(q, render("\n".join(lines)), markup=InlineKeyboardMarkup(buttons))


async def show_admin_delivery_history(q, page=1, status=None):
    from bot.handlers.callbacks import replace_screen
    rows, page, pages, total, status = await delivery_history(page, status=status)
    lines = [
        design.admin_signature("Delivery History")[0],
        design.ADMIN_RULE,
        design.display("DELIVERY HISTORY"),
        "",
        design.field("Records", "%d · page %d/%d" % (total, page, pages)),
        design.field("Filter", status or "ALL"),
        design.note("Delivery means Telegram accepted the message. It is not a read receipt."),
        "",
    ]
    buttons = []
    for row in rows:
        glyph, _ = design.status_word(row.get("status"))
        sender = _identity_from_row(row, "admin_")
        recipient = _identity_from_row(row, "recipient_")
        lines.append(design.bullet("%s %s · %s → %s · %s" % (
            glyph, row.get("delivery_id"), sender,
            "%s (ID %s)" % (recipient, row.get("recipient_telegram_id")),
            str(row.get("created_at") or "")[:16],
        )))
        if row.get("document_name") or row.get("scan_reference"):
            lines.append(design.note("  file/reference: %s%s" % (
                row.get("document_name") or "-",
                (" · " + row.get("scan_reference")) if row.get("scan_reference") else "",
            )))
        if row.get("message_text"):
            lines.append(design.note("  content: " + str(row.get("message_text"))[:160]))
        if row.get("telegram_message_id") is not None:
            lines.append(design.note("  telegram message id: %s" % row.get("telegram_message_id")))
        if row.get("error"):
            lines.append(design.note("  error: " + str(row.get("error"))[:160]))
        if str(row.get("status") or "").upper() == "FAILED":
            buttons.append([InlineKeyboardButton(
                (_emoji_get('ui.retry_0ce9f5', '🔁') + " Retry %s") % row.get("delivery_id"),
                callback_data="admin:msg:retry:%s" % row.get("delivery_id"),
            )])
    if not rows:
        lines.append(design.note("No delivery records match this filter."))
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(
            ("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="admin:msg:history:page:%d" % (page - 1),
        ))
    if page < pages:
        nav.append(InlineKeyboardButton(
            ("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="admin:msg:history:page:%d" % (page + 1),
        ))
    if nav:
        buttons.append(nav)
    buttons.append([
        InlineKeyboardButton((_emoji_get('ui.all_deliveries_1daa97', '📜') + " All Deliveries"), callback_data="admin:msg:history"),
        InlineKeyboardButton((_emoji_get('status.failed', '⚠️') + " Failed Only"), callback_data="admin:msg:history:failed"),
    ])
    buttons.extend(back_to_admin_menu().inline_keyboard)
    await replace_screen(q, render("\n".join(lines)), markup=InlineKeyboardMarkup(buttons))


async def retry_delivery(bot, delivery_id):
    """Retry one failed delivery with the stored content reference."""
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM admin_messages WHERE delivery_id=?", (delivery_id,),
    )
    if not row:
        return {"ok": False, "error": "Delivery record not found."}
    if str(row.get("status") or "").upper() != "FAILED":
        return {"ok": False, "error": "Only a failed delivery can be retried."}
    attempts = int(row.get("attempts") or 0) + 1
    recipient_id = row.get("recipient_telegram_id")
    dtype = str(row.get("document_type") or "").upper()
    caption = str(row.get("message_text") or "").strip()
    try:
        if dtype == "REPORT":
            doc = filename = None
            report_id = row.get("report_id")
            if report_id:
                from reports.generation import load_report_file
                report_row = await db.fetchone(
                    "SELECT * FROM report_records WHERE report_id=?", (report_id,),
                )
                doc, filename, _rtype = await load_report_file(report_row)
            if doc is None:
                doc, filename, _rtype = await _load_report(
                    recipient_id, row.get("scan_reference"),
                )
            if doc is None:
                raise ValueError("The stored report is not available for this user.")
            final_caption = (
                (caption + "\n\n" if caption else "")
                + (_emoji_get('reports.generate', '📄') + " DEIZZEN HOSTINTEL report · " + _emoji_get('ui.powered_deizzen_001_30ab6b', '⚡') + " POWERED BY DEIZZEN 001")
            )[:1024]
            message = await bot.send_document(
                chat_id=recipient_id, document=doc, filename=filename,
                caption=final_caption,
            )
            subject, detail = "Report delivered", filename
        elif dtype in ("PHOTO", "DOCUMENT"):
            file_id = row.get("document_file_id")
            if not file_id:
                raise ValueError(
                    "The original file reference is not stored. Send the file again."
                )
            final_caption = (
                (caption + "\n\n" if caption else "")
                + (_emoji_get('ui.deizzen_hostintel_powered_deizzen_001_248c01', '⚡') + " DEIZZEN HOSTINTEL · POWERED BY DEIZZEN 001")
            )[:1024]
            if dtype == "PHOTO":
                message = await bot.send_photo(
                    chat_id=recipient_id, photo=file_id, caption=final_caption,
                )
            else:
                message = await bot.send_document(
                    chat_id=recipient_id, document=file_id, caption=final_caption,
                )
            subject = "Document from the administrator"
            detail = row.get("document_name") or "document"
        else:
            if not caption:
                raise ValueError("There is no message content to retry.")
            sent = (
                (_emoji_get('ui.message_deizzen_hostintel_administrator_n_1959c3', '📩') + " Message from the DEIZZEN HOSTINTEL administrator\n\n")
                + caption + ("\n\n" + _emoji_get('ui.powered_deizzen_001_30ab6b', '⚡') + " POWERED BY DEIZZEN 001")
            )
            message = await bot.send_message(chat_id=recipient_id, text=sent[:4096])
            subject, detail = "Message from the administrator", caption[:240]
        message_id = getattr(message, "message_id", None)
        await update_delivery(
            delivery_id, "DELIVERED", telegram_message_id=message_id,
            attempts=attempts,
        )
        await _notify_recipient(recipient_id, delivery_id, subject, detail)
        await _adjust_batch_counts(row.get("broadcast_id"), success=True)
        return {
            "ok": True, "delivery_id": delivery_id, "message_id": message_id,
        }
    except Exception as e:
        await update_delivery(delivery_id, "FAILED", error=e, attempts=attempts)
        await _adjust_batch_counts(row.get("broadcast_id"), success=False)
        return {"ok": False, "delivery_id": delivery_id, "error": str(e)[:300]}


async def _adjust_batch_counts(broadcast_id, success):
    if not broadcast_id:
        return
    db = await get_db()
    batch = await db.fetchone(
        "SELECT delivered, failed FROM admin_message_batches WHERE broadcast_id=?",
        (broadcast_id,),
    )
    if not batch:
        return
    # A retried row was already counted as failed when it first failed.  Only
    # acceptance moves it from FAILED to DELIVERED; a failed retry keeps counts.
    if not success:
        return
    delivered = int(batch.get("delivered") or 0) + 1
    failed = max(0, int(batch.get("failed") or 0) - 1)
    await db.update("admin_message_batches", {
        "delivered": delivered, "failed": failed,
    }, "broadcast_id=?", (broadcast_id,))


def _target_prompt_markup(target_id, label=("%s Cancel" % _emoji_get("navigation.cancel", '❌'))):
    return InlineKeyboardMarkup([[
        InlineKeyboardButton(label, callback_data="admin:msg:cancel"),
    ]])


async def _entry_search(update, context):
    q = update.callback_query
    tg_id = q.from_user.id
    if not await can_message_users(tg_id):
        try:
            await q.answer("Administrator permission required.", show_alert=True)
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
        return ConversationHandler.END
    try:
        await q.answer()
    except Exception as e:
        logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
    await show_admin_search_prompt(q)
    return WAIT_SEARCH


async def _receive_search(update, context):
    tg_id = update.effective_user.id
    if not await can_message_users(tg_id):
        return ConversationHandler.END
    query = (update.message.text or "").strip()
    shim = type("_QueryShim", (), {
        "from_user": update.effective_user,
        "message": update.message,
    })()
    await show_admin_search_results(shim, query)
    return ConversationHandler.END


async def _entry(update, context):
    q = update.callback_query
    tg_id = q.from_user.id
    if not await can_message_users(tg_id):
        try:
            await q.answer("Administrator permission required.", show_alert=True)
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
        return ConversationHandler.END
    try:
        await q.answer()
    except Exception as e:
        logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
    parts = str(q.data or "").split(":")
    try:
        target_id = int(parts[3])
    except (IndexError, TypeError, ValueError):
        return ConversationHandler.END
    target = await get_user_identity(target_id)
    if not target.get("state"):
        await q.message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["denied"], "User Not Found"), "",
                design.warning("No registered account with that Telegram ID."),
            ])), parse_mode="HTML", reply_markup=back_to_admin_menu(),
        )
        return ConversationHandler.END
    context.user_data[TARGET_KEY] = target_id
    action = parts[2] if len(parts) > 2 else "compose"
    label = "Telegram ID %s" % target_id
    if action == "compose":
        context.user_data.pop(REF_KEY, None)
        await q.message.reply_text(
            render("\n".join([
                design.category((_emoji_get('ui.glyph_envelope_3b6719', '✉️')), "Send Message"), "",
                design.field("Recipient", label),
                design.note("Send the custom message as your next message."),
                design.note("Send /cancel to stop."),
            ])), parse_mode="HTML", reply_markup=_target_prompt_markup(target_id),
        )
        return WAIT_TEXT
    if action == "document":
        context.user_data.pop(REF_KEY, None)
        await q.message.reply_text(
            render("\n".join([
                design.category((_emoji_get('ui.glyph_paperclip_99ccc3', '📎')), "Send Document"), "",
                design.field("Recipient", label),
                design.note("Send the document or photo now. Its caption is the explanatory message."),
                design.note("Send /cancel to stop."),
            ])), parse_mode="HTML", reply_markup=_target_prompt_markup(target_id),
        )
        return WAIT_DOCUMENT
    if action == "sendreport":
        reference = ":".join(parts[4:])
        context.user_data[REF_KEY] = reference
        await q.message.reply_text(
            render("\n".join([
                design.category((_emoji_get('ui.glyph_page_facing_up_c898d4', '📄')), "Send Report"), "",
                design.field("Recipient", label),
                design.field("Report", reference),
                design.note("Send an explanatory message now, or send /skip to deliver without one."),
                design.note("Send /cancel to stop."),
            ])), parse_mode="HTML", reply_markup=_target_prompt_markup(target_id),
        )
        return WAIT_REPORT_CAPTION
    return ConversationHandler.END


async def _receive_text(update, context):
    tg_id = update.effective_user.id
    if context.user_data.get("admin_broadcast_media"):
        kind = context.user_data.get("admin_broadcast_media")
        await update.message.reply_text(
            render("\n".join([
                design.category((_emoji_get('ui.glyph_paperclip_99ccc3', '📎')), "Broadcast Attachment"), "",
                design.warning("Send a %s now, or send /cancel." % kind),
            ])), parse_mode="HTML",
        )
        return WAIT_DOCUMENT
    target_id = context.user_data.get(TARGET_KEY)
    if not await can_message_users(tg_id) or not target_id:
        return ConversationHandler.END
    text = (update.message.text or "").strip()
    result = await deliver_text(context.bot, tg_id, target_id, text)
    await _send_delivery_feedback(update, target_id, result, "Message")
    context.user_data.pop(TARGET_KEY, None)
    context.user_data.pop(REF_KEY, None)
    return ConversationHandler.END


async def _receive_document(update, context):
    tg_id = update.effective_user.id
    if context.user_data.get("admin_broadcast_media"):
        from bot.handlers import message_users
        if not await can_message_users(tg_id):
            context.user_data.pop("admin_broadcast_media", None)
            return ConversationHandler.END
        done = await message_users.preview_broadcast_media(update, context, tg_id)
        return ConversationHandler.END if done else WAIT_DOCUMENT
    target_id = context.user_data.get(TARGET_KEY)
    if not await can_message_users(tg_id) or not target_id:
        return ConversationHandler.END
    message = update.message
    document = getattr(message, "document", None)
    photo = (getattr(message, "photo", None) or [None])[-1]
    if document is not None:
        result = await deliver_document(
            context.bot, tg_id, target_id, document,
            caption=message.caption or "", is_photo=False,
        )
    elif photo is not None:
        result = await deliver_document(
            context.bot, tg_id, target_id, photo,
            caption=message.caption or "", is_photo=True,
        )
    else:
        await message.reply_text(
            render("\n".join([
                design.category((_emoji_get('ui.glyph_paperclip_99ccc3', '📎')), "Send Document"), "",
                design.warning("Send a document or photo, or send /cancel."),
            ])), parse_mode="HTML",
            reply_markup=_target_prompt_markup(target_id),
        )
        return WAIT_DOCUMENT
    await _send_delivery_feedback(update, target_id, result, "Document")
    context.user_data.pop(TARGET_KEY, None)
    context.user_data.pop(REF_KEY, None)
    return ConversationHandler.END


async def _receive_report_caption(update, context):
    tg_id = update.effective_user.id
    target_id = context.user_data.get(TARGET_KEY)
    reference = context.user_data.get(REF_KEY)
    if not await can_message_users(tg_id) or not target_id or not reference:
        return ConversationHandler.END
    caption = (update.message.text or "").strip()
    result = await deliver_report(
        context.bot, tg_id, target_id, reference, caption=caption,
    )
    await _send_delivery_feedback(update, target_id, result, "Report")
    context.user_data.pop(TARGET_KEY, None)
    context.user_data.pop(REF_KEY, None)
    return ConversationHandler.END


async def _skip_report_caption(update, context):
    tg_id = update.effective_user.id
    target_id = context.user_data.get(TARGET_KEY)
    reference = context.user_data.get(REF_KEY)
    if not await can_message_users(tg_id) or not target_id or not reference:
        return ConversationHandler.END
    result = await deliver_report(context.bot, tg_id, target_id, reference, caption="")
    await _send_delivery_feedback(update, target_id, result, "Report")
    context.user_data.pop(TARGET_KEY, None)
    context.user_data.pop(REF_KEY, None)
    return ConversationHandler.END


async def _send_delivery_feedback(update, target_id, result, label):
    message = update.effective_message
    if result.get("ok"):
        lines = [
            design.category((_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')), "%s Delivered" % label), "",
            design.field("Recipient", "Telegram ID %s" % target_id),
            design.field("Delivery reference", result.get("delivery_id")),
        ]
        if result.get("filename"):
            lines.append(design.field("File", result.get("filename")))
        if result.get("message_id"):
            lines.append(design.field("Telegram message ID", result.get("message_id")))
        lines += ["", design.note("Telegram accepted the delivery.")]
    else:
        lines = [
            design.category((_emoji_get('ui.glyph_cross_mark_dc95ab', '❌')), "%s Not Delivered" % label), "",
            design.field("Recipient", "Telegram ID %s" % target_id),
            design.field("Delivery reference", result.get("delivery_id")),
            design.warning(str(result.get("error") or "Telegram rejected the delivery.")[:300]),
            "",
            design.note("The delivery was recorded as FAILED."),
        ]
    await message.reply_text(
        render("\n".join(lines)), parse_mode="HTML",
        reply_markup=back_to_admin_menu(),
    )


async def cancel_message(update, context):
    context.user_data.pop(TARGET_KEY, None)
    context.user_data.pop(REF_KEY, None)
    context.user_data.pop("admin_broadcast_media", None)
    context.user_data.pop("admin_broadcast_media_payload", None)
    await update.message.reply_text(
        render("\n".join([
            design.category(design.GLYPH["cancel"], "Message Cancelled"), "",
            design.note("Nothing was sent."),
        ])), parse_mode="HTML", reply_markup=back_to_admin_menu(),
    )
    return ConversationHandler.END


async def cancel_callback(update, context):
    q = update.callback_query
    try:
        await q.answer()
    except Exception as e:
        logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
    context.user_data.pop(TARGET_KEY, None)
    context.user_data.pop(REF_KEY, None)
    context.user_data.pop("admin_broadcast_media", None)
    context.user_data.pop("admin_broadcast_media_payload", None)
    text = render("\n".join([
        design.category(design.GLYPH["cancel"], "Message Cancelled"), "",
        design.note("Nothing was sent."),
    ]))
    try:
        await q.edit_message_text(
            text, parse_mode="HTML", reply_markup=back_to_admin_menu(),
        )
    except Exception:
        await q.message.reply_text(
            text, parse_mode="HTML", reply_markup=back_to_admin_menu(),
        )
    return ConversationHandler.END


async def _entry_broadcast_media(update, context):
    """Collect a photo or document for a multi-recipient broadcast."""
    from telegram import InlineKeyboardButton as _Btn, InlineKeyboardMarkup as _Markup
    q = update.callback_query
    tg_id = q.from_user.id
    if not await can_message_users(tg_id):
        try:
            await q.answer("Administrator permission required.", show_alert=True)
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
        return ConversationHandler.END
    try:
        await q.answer()
    except Exception as e:
        logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
    data = context.user_data
    if data.get("admin_broadcast_scope"):
        kind = "photo" if str(q.data or "").endswith(":photo") else "document"
        data["admin_broadcast_media"] = kind
        await q.message.reply_text(
            render("\n".join([
                design.category((_emoji_get('ui.glyph_paperclip_99ccc3', '📎')), "Broadcast Attachment"), "",
                design.field("Target", data.get("admin_broadcast_scope")),
                design.note("Send the %s now. Its caption becomes the message text." % kind),
                design.note("The attachment is previewed before it is sent."),
                design.note("Send /cancel to stop."),
            ])), parse_mode="HTML",
            reply_markup=_Markup([[InlineKeyboardButton(
                ("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:msg:cancel",
            )]]),
        )
        return WAIT_DOCUMENT
    await q.message.reply_text(
        render("\n".join([
            design.category((_emoji_get('ui.glyph_paperclip_99ccc3', '📎')), "Broadcast Attachment"), "",
            design.note("Choose a recipient scope and compose a broadcast first."),
        ])), parse_mode="HTML", reply_markup=back_to_admin_menu(),
    )
    return ConversationHandler.END


async def _navigation_escape(update, context):
    """Leave a message form without sending anything."""
    from bot.handlers.callbacks import callback_router
    context.user_data.pop(TARGET_KEY, None)
    context.user_data.pop(REF_KEY, None)
    context.user_data.pop("admin_broadcast_media", None)
    context.user_data.pop("admin_broadcast_media_payload", None)
    await callback_router(update, context)
    return ConversationHandler.END


admin_message_conversation = ConversationHandler(
    entry_points=[
        CallbackQueryHandler(
            _entry_broadcast_media,
            pattern=r"^admin:msg:bcast_media:(photo|document)$",
        ),
        CallbackQueryHandler(_entry_search, pattern=r"^admin:msg:search$"),
        CallbackQueryHandler(_entry, pattern=r"^admin:msg:compose:\d+$"),
        CallbackQueryHandler(_entry, pattern=r"^admin:msg:document:\d+$"),
        CallbackQueryHandler(_entry, pattern=r"^admin:msg:sendreport:\d+:[A-Za-z0-9_-]+$"),
    ],
    states={
        WAIT_TEXT: [
            MessageHandler(filters.TEXT & ~filters.COMMAND, _receive_text),
            MessageHandler(filters.Document.ALL | filters.PHOTO, _receive_document),
        ],
        WAIT_DOCUMENT: [
            MessageHandler(filters.Document.ALL | filters.PHOTO, _receive_document),
            MessageHandler(filters.TEXT & ~filters.COMMAND, _receive_text),
        ],
        WAIT_REPORT_CAPTION: [
            MessageHandler(filters.TEXT & ~filters.COMMAND, _receive_report_caption),
            CommandHandler("skip", _skip_report_caption),
        ],
        WAIT_SEARCH: [
            MessageHandler(filters.TEXT & ~filters.COMMAND, _receive_search),
        ],
    },
    fallbacks=[
        CommandHandler("cancel", cancel_message),
        CallbackQueryHandler(cancel_callback, pattern=r"^admin:msg:cancel$"),
        CallbackQueryHandler(
            _navigation_escape,
            pattern=r"^(nav:back|admin:menu|admin:full|admin:message|admin:msg:history|admin:msg:history:.*|admin:msg:user:\d+)$",
        ),
    ],
)
