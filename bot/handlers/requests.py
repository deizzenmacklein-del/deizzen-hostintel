"""User requests: a user asks the administrator for something, inside the bot.

The button opens one short conversation.  The text the user types is sent to
the administrator exactly as written, together with the sender's Telegram ID
and username.  The user is told the truth about what happened.
"""
from bot.ui.emoji import get as _emoji_get
import logging

from telegram import Update
from telegram.ext import (
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    ConversationHandler,
    MessageHandler,
    filters,
)

from bot.keyboards.user_kb import back_to_user_menu
from bot.ui import design
from bot.ui.formatting import render
from config.settings import Config
from database.db import get_db, now_iso
from notifications.centre import notify_user_request

logger = logging.getLogger(__name__)

ASKING = 1
MAX_REQUEST = 3500

REQUEST_CATEGORIES = [
    "GENERAL", "ACCESS", "SCANNING", "REPORT", "INVOICE", "PAYMENT",
    "TECHNICAL", "SECURITY", "ACCOUNT", "OTHER",
]


def _new_request_id():
    import uuid
    return "REQ-" + uuid.uuid4().hex[:10]


async def _add_history(request_id, action, actor_id=None, detail=None):
    db = await get_db()
    await db.insert("user_request_history", {
        "request_id": request_id, "action": action, "actor_telegram_id": actor_id,
        "detail": (str(detail)[:1000] if detail else None), "created_at": now_iso(),
    })


async def create_request(user_id, category, subject, description, reference=None):
    """Store one user request and its initial history entry."""
    db = await get_db()
    category = str(category or "GENERAL").strip().upper()[:40] or "GENERAL"
    subject = str(subject or "").strip()[:160]
    description = str(description or "").strip()[:MAX_REQUEST]
    if not subject:
        subject = description[:80] or "User request"
    if not description:
        raise ValueError("A request description is required.")
    request_id = _new_request_id()
    now = now_iso()
    await db.insert("user_requests", {
        "request_id": request_id, "user_telegram_id": user_id,
        "category": category, "subject": subject, "description": description,
        "reference": (str(reference)[:120] if reference else None),
        "status": "PENDING", "created_at": now, "updated_at": now,
    })
    await _add_history(request_id, "submitted", user_id, "Request submitted by user.")
    return await get_request(request_id)


async def get_request(request_id, user_id=None):
    db = await get_db()
    if user_id is not None:
        return await db.fetchone(
            "SELECT * FROM user_requests WHERE request_id=? AND user_telegram_id=?",
            (request_id, user_id),
        )
    return await db.fetchone("SELECT * FROM user_requests WHERE request_id=?", (request_id,))


async def list_user_requests(user_id, page=1, per_page=6):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    total = int((await db.fetchone(
        "SELECT COUNT(*) c FROM user_requests WHERE user_telegram_id=?", (user_id,),
    ) or {}).get("c") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT * FROM user_requests WHERE user_telegram_id=? ORDER BY id DESC LIMIT ? OFFSET ?",
        (user_id, per_page, (page - 1) * per_page),
    )
    return rows, page, pages, total


async def list_all_requests(status=None, page=1, per_page=8):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    where = ""
    params = []
    if status:
        where = " WHERE status=?"
        params.append(str(status).upper())
    total = int((await db.fetchone(
        "SELECT COUNT(*) c FROM user_requests" + where, tuple(params),
    ) or {}).get("c") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT * FROM user_requests" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
        tuple(params) + (per_page, (page - 1) * per_page),
    )
    return rows, page, pages, total


async def respond_request(request_id, actor_id, response, status="RESOLVED"):
    """Store an administrator response and optional status change."""
    db = await get_db()
    request = await get_request(request_id)
    if not request:
        raise ValueError("Request not found.")
    status = str(status or "RESOLVED").upper()
    if status not in ("PENDING", "RESOLVED", "UNRESOLVED"):
        status = "RESOLVED"
    now = now_iso()
    data = {
        "response": str(response or "").strip()[:3000] or request.get("response"),
        "status": status, "assigned_to": actor_id, "updated_at": now,
    }
    if status in ("RESOLVED", "UNRESOLVED"):
        data["resolved_at"] = now if status == "RESOLVED" else request.get("resolved_at")
    await db.update("user_requests", data, "request_id=?", (request_id,))
    await _add_history(
        request_id, "admin_response", actor_id,
        "%s: %s" % (status, str(response or "")[:500]),
    )
    try:
        from notifications.centre import USER_REQUESTS, add
        await add(
            request["user_telegram_id"], USER_REQUESTS, "request_answered",
            subject="Request %s %s" % (request_id, status.title()),
            detail=str(response or "")[:240],
            dedupe_key="request_answered:%s:%s" % (request_id, now),
        )
    except Exception:
        logger.debug("request response notification skipped")
    from security.audit import log_audit
    await log_audit(actor_id, "user_request_responded", "request", request_id,
                    "%s · %s" % (status, str(response or "")[:200]))
    return await get_request(request_id)


async def request_history(request_id):
    db = await get_db()
    return await db.fetchall(
        "SELECT * FROM user_request_history WHERE request_id=? ORDER BY id", (request_id,),
    )


async def show_my_requests(q, tg_id, page=1):
    rows, page, pages, total = await list_user_requests(tg_id, page)
    lines = [
        design.category((_emoji_get('ui.glyph_memo_edc472', '📝')), "My Requests"), "",
        design.field("Requests", "%d · page %d/%d" % (total, page, pages)),
        design.note("Only your own requests are shown."),
        "",
    ]
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    kb = []
    for row in rows:
        glyph, _ = design.status_word(row.get("status"))
        lines.append(design.bullet("%s %s · %s · %s · %s" % (
            glyph, row.get("request_id"), row.get("category"), row.get("status"),
            str(row.get("created_at") or "")[:16],
        )))
        lines.append(design.note("  %s" % row.get("subject")))
        kb.append([InlineKeyboardButton(
            "%s %s · %s" % (glyph, row.get("request_id"), str(row.get("subject"))[:26]),
            callback_data="request:view:%s" % row.get("request_id"),
        )])
    if not rows:
        lines.append(design.note("You have not submitted any requests yet."))
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="request:mine:%d" % (page - 1)))
    if page < pages:
        nav.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="request:mine:%d" % (page + 1)))
    if nav:
        kb.append(nav)
    kb.append([InlineKeyboardButton((_emoji_get('ui.send_request_bf1708', '📝') + " Send Request"), callback_data="request:send")])
    from bot.handlers.callbacks import replace_screen
    await replace_screen(
        q, render("\n".join(lines)),
        markup=InlineKeyboardMarkup(kb + list(back_to_user_menu().inline_keyboard)),
    )


async def show_request_detail(q, tg_id, request_id):
    row = await get_request(request_id, tg_id)
    from bot.handlers.callbacks import replace_screen
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    if not row:
        await replace_screen(
            q, render("\n".join([
                design.category(design.GLYPH["denied"], "Request Not Available"), "",
                design.warning("That request does not belong to this account."),
            ])), markup=back_to_user_menu(),
        )
        return
    history = await request_history(request_id)
    lines = [
        design.category((_emoji_get('ui.glyph_memo_edc472', '📝')), "Request Detail"), "",
        design.field("Request ID", row.get("request_id")),
        design.field("Category", row.get("category")),
        design.field("Subject", row.get("subject")),
        design.field("Status", row.get("status")),
        design.field("Submitted", str(row.get("created_at") or "")[:19]),
        design.field("Reference", row.get("reference") or "-"),
        design.field("Assigned administrator", row.get("assigned_to") or "-"),
        design.field("Resolution date", str(row.get("resolved_at") or "-")[:19]),
        "",
        design.category((_emoji_get('ui.glyph_page_facing_up_c898d4', '📄')), "Description"),
        str(row.get("description") or ""),
    ]
    if row.get("response"):
        lines += ["", design.category((_emoji_get('ui.glyph_speech_balloon_eabdd4', '💬')), "Administrator Response"), str(row.get("response"))]
    if history:
        lines += ["", design.category((_emoji_get('ui.glyph_clock_face_three_oclock_8d8757', '🕒')), "History")]
        for item in history:
            lines.append(design.bullet("%s · %s · %s" % (
                str(item.get("created_at") or "")[:19], item.get("action"),
                item.get("detail") or "",
            )))
    await replace_screen(q, render("\n".join(lines)), markup=InlineKeyboardMarkup([
        [InlineKeyboardButton((_emoji_get('ui.my_requests_da972b', '⬅️') + " My Requests"), callback_data="request:mine:1")],
        *list(back_to_user_menu().inline_keyboard),
    ]))


def configured_contact_username():
    """The configured administrator handle, or None when no real handle is set.

    One configuration source (Config.CONTACT_USERNAME) owns the public profile
    link, so every panel and button opens the same administrator account.
    """
    raw = str(getattr(Config, "CONTACT_USERNAME", "") or "").strip().lstrip("@")
    if not raw or raw.upper() == "YOUR_TELEGRAM_USERNAME":
        return None
    return raw


async def resolve_admin_contact():
    """The administrator a user should write to.

    The configured contact handle owns the profile link.  The delivery
    destination is the primary owner, or the first active administrator.
    A configured handle is used even when the database has no username.
    """
    db = await get_db()
    primary = getattr(Config, "PRIMARY_OWNER_ID", 0)
    configured = configured_contact_username()
    if configured:
        if primary:
            return {"telegram_id": primary, "username": configured}
        rows = await db.fetchall(
            "SELECT telegram_id FROM administrators WHERE active=1 ORDER BY id ASC"
        )
        if rows:
            return {"telegram_id": rows[0]["telegram_id"], "username": configured}
        return {"telegram_id": None, "username": configured}
    if primary:
        row = await db.fetchone("SELECT username FROM users WHERE telegram_id=?", (primary,))
        if row and row["username"]:
            return {"telegram_id": primary, "username": str(row["username"]).lstrip("@")}
    rows = await db.fetchall(
        "SELECT a.telegram_id AS telegram_id, u.username AS username "
        "FROM administrators a LEFT JOIN users u ON u.telegram_id = a.telegram_id "
        "WHERE a.active=1 ORDER BY a.id ASC"
    )
    for row in rows:
        if row["username"]:
            return {"telegram_id": row["telegram_id"], "username": str(row["username"]).lstrip("@")}
    for row in rows:
        if row["telegram_id"]:
            return {"telegram_id": row["telegram_id"], "username": None}
    if primary:
        return {"telegram_id": primary, "username": None}
    return {"telegram_id": None, "username": None}


def contact_link(username):
    """A working Telegram profile link, or None when there is no username."""
    name = str(username or "").strip().lstrip("@")
    if not name:
        return None
    return f"https://t.me/{name}"


async def start_request(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    await q.answer()
    lines = [
        design.category((_emoji_get('ui.glyph_memo_edc472', '📝')), "Send a Request"),
        "",
        design.field("Categories", ", ".join(REQUEST_CATEGORIES)),
        design.note("Type your category and message, for example:"),
        design.note("SCANNING | Please check example.com report"),
        design.note("Or type your message only; it is stored as GENERAL."),
        design.note("Your request is stored with a Request ID and sent to the administrator."),
        design.note("Send /cancel to stop without sending."),
    ]
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    await q.message.reply_text(
        render("\n".join(lines)), parse_mode="HTML",
        reply_markup=InlineKeyboardMarkup([
            [InlineKeyboardButton((_emoji_get('ui.my_requests_baa40e', '📝') + " My Requests"), callback_data="request:mine:1")],
            *list(back_to_user_menu().inline_keyboard),
        ]),
    )
    return ASKING


async def receive_request(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    text = (update.message.text or "").strip()[:MAX_REQUEST]
    if not text:
        await update.message.reply_text((_emoji_get('ui.please_type_your_request_as_1bae7c', '📝') + " Please type your request as one message."))
        return ASKING
    category = "GENERAL"
    subject = text[:80]
    description = text
    if "|" in text:
        first, rest = text.split("|", 1)
        candidate = first.strip().upper()
        if candidate in REQUEST_CATEGORIES and rest.strip():
            category = candidate
            description = rest.strip()
            subject = description[:80]
    request_row = None
    try:
        request_row = await create_request(user.id, category, subject, description)
    except Exception as e:
        logger.error("request persistence failed: %s", e)
    request_id = (request_row or {}).get("request_id")
    contact = await resolve_admin_contact()
    sent = False
    if contact["telegram_id"]:
        reply_to = ("@" + contact["username"]) if contact["username"] else f"ID {contact['telegram_id']}"
        body = (
            (_emoji_get('ui.new_user_request_n_1c9825', '📝') + " New user request\n")
            + (f"{_emoji_get('ui.request_id_c57e00', '🗂️')} Request ID: {request_id}\n" if request_id else "")
            + f"{_emoji_get('ui.category_5c2d76', '📂')} Category: {category}\n"
            f"{_emoji_get('ui.telegram_id_8d2c6e', '🆔')} Telegram ID: {user.id}\n"
            f"{_emoji_get('ui.username_6aab34', '👤')} Username: @{user.username or '-'}\n"
            f"{_emoji_get('ui.reply_23899f', '📩')} Reply to: {reply_to}\n\n"
            f"{description}"
        )
        try:
            await context.bot.send_message(chat_id=contact["telegram_id"], text=body)
            sent = True
        except Exception as e:
            logger.error("request delivery failed: %s", e)
    if sent:
        title, mark, note = "Request Sent", (_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')), "The administrator has your message."
        if request_id:
            try:
                await _add_history(request_id, "sent_to_admin", user.id, "Delivered to administrator.")
            except Exception:
                pass
        try:
                            await notify_user_request(user.id, "Request sent", text[:80], request_id=request_id)
        except Exception:
            logger.error("request notification failed")
    else:
        title, mark, note = "Request Not Sent", (_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "The message did not reach the administrator. Try again later."
        if request_id:
            try:
                await _add_history(request_id, "delivery_failed", user.id, "Administrator delivery failed.")
            except Exception:
                pass
    detail_lines = [design.category(mark, title), ""]
    if request_id:
        detail_lines.append(design.field("Request ID", request_id))
        detail_lines.append(design.field("Category", category))
        detail_lines.append(design.field("Status", "PENDING"))
        detail_lines.append("")
    detail_lines.append(design.note(note))
    await update.message.reply_text(
        render("\n".join(detail_lines)),
        parse_mode="HTML", reply_markup=back_to_user_menu(),
    )
    return ConversationHandler.END


async def cancel_request(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        (_emoji_get('ui.request_cancelled_nothing_was_sent_c046e5', '🛑') + " Request cancelled. Nothing was sent."), reply_markup=back_to_user_menu(),
    )
    return ConversationHandler.END


async def _navigation_escape(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Let navigation leave this prompt without sending a request."""
    from bot.handlers.callbacks import callback_router
    await callback_router(update, context)
    return ConversationHandler.END


request_conversation = ConversationHandler(
    entry_points=[CallbackQueryHandler(start_request, pattern=r"^request:send$")],
    states={ASKING: [MessageHandler(filters.TEXT & ~filters.COMMAND, receive_request)]},
    fallbacks=[
        CommandHandler("cancel", cancel_request),
        CallbackQueryHandler(
            _navigation_escape,
            pattern=r"^(nav:back|user:menu|user:usermenu|user:host_scanner|request:send)$",
        ),
    ],
)
