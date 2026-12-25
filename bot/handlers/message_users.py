"""Message Users dashboard: individual, selected, bulk and filtered messaging."""
from bot.ui.emoji import get as _emoji_get
import asyncio
import logging
import sqlite3
import uuid

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.handlers.admin_messages import (
    deliver_text, delivery_history, record_delivery, search_users, update_delivery,
)
from bot.keyboards.admin_kb import back_to_admin_menu, submenu_kb
from bot.operations import new_id
from bot.ui import design
from bot.ui.formatting import render
from database.db import get_db, now_iso
from security.audit import log_audit
from security.auth import PERM_MESSAGE_BROADCAST, PERM_USER_MGMT, has_permission, is_admin

logger = logging.getLogger(__name__)

ELIGIBLE_STATES = ("APPROVED",)
STATUS_GROUPS = ["APPROVED", "PENDING", "SUSPENDED", "BLOCKED", "REJECTED", "REVOKED"]
_selected = {}


async def _screen(q, text, markup=None):
    from bot.handlers.callbacks import replace_screen
    await replace_screen(q, render(text), markup=markup)


async def _permitted(tg_id):
    return await is_admin(tg_id) and (
        await has_permission(tg_id, PERM_MESSAGE_BROADCAST)
        or await has_permission(tg_id, PERM_USER_MGMT)
    )


def _user_label(row):
    username = str(row.get("username") or "").strip().lstrip("@")
    name = str(row.get("display_name") or "").strip()
    if username:
        return "@" + username
    return name[:28] or "ID %s" % row.get("telegram_id")


async def _one(db, sql, params=()):
    row = await db.fetchone(sql, params)
    return int((row or {}).get("c") or 0)


async def eligible_recipients():
    db = await get_db()
    return await db.fetchall(
        "SELECT telegram_id, username, display_name, state, created_at FROM users "
        "WHERE state='APPROVED' ORDER BY id ASC"
    )


async def exclusion_summary():
    db = await get_db()
    rows = await db.fetchall(
        "SELECT state, COUNT(*) c FROM users GROUP BY state"
    )
    reasons = []
    total_excluded = 0
    for row in rows:
        state = str(row.get("state") or "UNKNOWN").upper()
        count = int(row.get("c") or 0)
        if state not in ELIGIBLE_STATES:
            reasons.append("%s: %d (account status is not eligible for broadcast)" % (state, count))
            total_excluded += count
    return total_excluded, reasons


async def ensure_templates():
    db = await get_db()
    row = await db.fetchone("SELECT COUNT(*) c FROM admin_message_templates")
    if int((row or {}).get("c") or 0):
        return
    now = now_iso()
    defaults = [
        ("maintenance", "Scheduled maintenance", "Scheduled maintenance",
         "Hello, DEIZZEN HOSTINTEL will undergo scheduled maintenance. Scans may pause briefly."),
        ("welcome", "Welcome message", "Welcome to DEIZZEN HOSTINTEL",
         "Welcome to DEIZZEN HOSTINTEL. Your access is active. Use /start to open the dashboard."),
    ]
    for tid, name, subject, body in defaults:
        await db.insert("admin_message_templates", {
            "template_id": tid, "name": name, "subject": subject, "body": body,
            "active": 1, "created_at": now, "updated_at": now,
        })


async def dashboard(q, context, tg_id):
    from bot.ui.emoji import get as emoji_get
    db = await get_db()
    eligible = await _one(db, "SELECT COUNT(*) c FROM users WHERE state='APPROVED'")
    sent = await _one(db, "SELECT COUNT(*) c FROM admin_messages")
    delivered = await _one(db, "SELECT COUNT(*) c FROM admin_messages WHERE status='DELIVERED'")
    failed = await _one(db, "SELECT COUNT(*) c FROM admin_messages WHERE status='FAILED'")
    recent = await db.fetchall(
        "SELECT delivery_id, recipient_telegram_id, status, created_at FROM admin_messages ORDER BY id DESC LIMIT 5"
    )
    lines = [
        design.admin_signature("Message Users")[0], design.ADMIN_RULE,
        design.display("MESSAGE USERS"), "",
        design.field("Total eligible recipients", eligible),
        design.field("Messages sent", sent),
        design.field("Successful Telegram deliveries", delivered),
        design.field("Failed deliveries", failed),
        "",
        design.category(emoji_get("admin.messages", (_emoji_get('ui.glyph_incoming_envelope_3bebbb', '📨'))), "Recent Message Activity"),
    ]
    if not recent:
        lines.append(design.note("No messages have been sent yet."))
    for row in recent:
        glyph, _ = design.status_word(row.get("status"))
        lines.append(design.bullet("%s %s → %s · %s" % (
            glyph, row.get("delivery_id"), row.get("recipient_telegram_id"),
            str(row.get("created_at") or "")[:16],
        )))
    lines += ["", design.note("DELIVERED means Telegram accepted the message. It is not a read receipt.")]
    markup = feature_section_menu_messages([
        ("%s Message One User" % emoji_get("admin.messages.one", (_emoji_get('ui.glyph_bust_in_silhouette_ec12ea', '👤'))), "admin:msg:one:1"),
        ("%s Message Selected Users" % emoji_get("admin.messages.selected", (_emoji_get('ui.glyph_busts_in_silhouette_b5848e', '👥'))), "admin:msg:selected"),
        ("%s Message All Eligible Users" % emoji_get("admin.messages.all", (_emoji_get('ui.glyph_public_address_loudspeaker_154b98', '📢'))), "admin:msg:all"),
        ("%s Message by Account Status" % emoji_get("admin.messages.by_status", (_emoji_get('ui.glyph_label_29f3d9', '🏷️'))), "admin:msg:status"),
        ("%s Message by User Group" % emoji_get("admin.messages.by_group", (_emoji_get('ui.glyph_busts_in_silhouette_b5848e', '👥'))), "admin:msg:group"),
        ("%s Broadcast Stored Report" % emoji_get("admin.messages.reports", (_emoji_get('ui.glyph_page_facing_up_c898d4', '📄'))), "admin:msg:report"),
        ("%s Message History" % emoji_get("admin.messages.history", (_emoji_get('ui.glyph_scroll_ab67c3', '📜'))), "admin:msg:history"),
        ("%s Failed Deliveries" % emoji_get("admin.messages.failed", (_emoji_get('ui.glyph_warning_sign_76e163', '⚠️'))), "admin:msg:history:failed"),
        ("%s Saved Templates" % emoji_get("admin.messages.templates", (_emoji_get('ui.glyph_memo_edc472', '📝'))), "admin:msg:templates"),
    ])
    await _screen(q, "\n".join(lines), markup)


def feature_section_menu_messages(items):
    from bot.ui.emoji import get as emoji_get
    rows = []
    for i in range(0, len(items), 2):
        rows.append([InlineKeyboardButton(lbl, callback_data=cb) for lbl, cb in items[i:i + 2]])
    rows.append([
        InlineKeyboardButton("%s Back" % emoji_get("navigation.back", _emoji_get("navigation.back", "↩️")), callback_data="admin:menu"),
        InlineKeyboardButton("%s Admin Panel" % emoji_get("brand.admin", (_emoji_get('ui.glyph_crown_798373', '👑'))), callback_data="admin:menu"),
    ])
    rows.append([InlineKeyboardButton(
        "%s Back to Main Dashboard" % emoji_get("navigation.dashboard", (_emoji_get('ui.glyph_house_building_9e0036', '🏠'))),
        callback_data="user:menu",
    )])
    return InlineKeyboardMarkup(rows)


def msg_nav(rows, parent="admin:message"):
    return submenu_kb(parent, rows)


async def picker(q, tg_id, page=1):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    per_page = 8
    total = await _one(db, "SELECT COUNT(*) c FROM users")
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT telegram_id, username, display_name, state FROM users ORDER BY id DESC LIMIT ? OFFSET ?",
        (per_page, (page - 1) * per_page),
    )
    lines = [
        design.admin_signature("Message One User")[0], design.ADMIN_RULE,
        design.display("MESSAGE ONE USER"), "",
        design.field("Registered users", "%d · page %d/%d" % (total, page, pages)),
    ]
    kb = []
    for row in rows:
        glyph, _ = design.status_word(row.get("state"))
        lines.append(design.bullet("%s %s · %s · %s" % (
            glyph, _user_label(row), row.get("telegram_id"), row.get("state"),
        )))
        kb.append([InlineKeyboardButton(
            "%s %s · %s" % (glyph, _user_label(row), row.get("telegram_id")),
            callback_data="admin:msg:user:%s" % row.get("telegram_id"),
        )])
    if not rows:
        lines.append(design.note("No registered users."))
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="admin:msg:one:%d" % (page - 1)))
    if page < pages:
        nav.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="admin:msg:one:%d" % (page + 1)))
    if nav:
        kb.append(nav)
    kb.append([InlineKeyboardButton((_emoji_get('users.search', '🔍') + " Search Users"), callback_data="admin:msg:search")])
    await _screen(q, "\n".join(lines), msg_nav(kb))


async def selected_overview(q, tg_id):
    db = await get_db()
    ids = sorted(_selected.get(tg_id, set()))
    lines = [
        design.admin_signature("Message Selected Users")[0], design.ADMIN_RULE,
        design.display("MESSAGE SELECTED USERS"), "",
        design.field("Selected recipients", len(ids)),
        design.note("Add or remove users below. Blocked, suspended and other ineligible accounts are excluded."),
        "",
    ]
    kb = []
    for tid in ids:
        row = await db.fetchone("SELECT * FROM users WHERE telegram_id=?", (tid,))
        if not row:
            continue
        eligible = str(row.get("state")).upper() in ELIGIBLE_STATES
        glyph, _ = design.status_word(row.get("state"))
        lines.append(design.bullet("%s %s · %s · %s%s" % (
            glyph, _user_label(row), tid, row.get("state"),
            "" if eligible else " · EXCLUDED (ineligible status)",
        )))
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.remove_ad4056', '➖') + " Remove %s · %s") % (_user_label(row), tid),
            callback_data="admin:msg:selrem:%s" % tid,
        )])
    eligible_ids = []
    for tid in ids:
        row = await db.fetchone("SELECT state FROM users WHERE telegram_id=?", (tid,))
        if row and str(row.get("state")).upper() in ELIGIBLE_STATES:
            eligible_ids.append(tid)
    if eligible_ids:
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.compose_selected_recipients_3a4902', '✉️') + " Compose to %d selected recipients") % len(eligible_ids),
            callback_data="admin:msg:selsend",
        )])
    kb.append([
        InlineKeyboardButton((_emoji_get('ui.add_search_users_dd8d53', '➕') + " Add / Search Users"), callback_data="admin:msg:selsearch"),
        InlineKeyboardButton((_emoji_get('ui.clear_selection_c32d5c', '🧹') + " Clear Selection"), callback_data="admin:msg:selclear"),
    ])
    await _screen(q, "\n".join(lines), msg_nav(kb))


async def select_search_prompt(q):
    lines = [
        design.admin_signature("Add Selected Recipients")[0], design.ADMIN_RULE,
        design.display("SEARCH USERS TO ADD"), "",
        design.note("Send a username, display name or Telegram ID to find users."),
        design.note("Send /cancel to stop."),
    ]
    await _screen(q, "\n".join(lines), msg_nav([[InlineKeyboardButton(
        ("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:msg:selected",
    )]]))


async def select_search_results(q, tg_id, query):
    rows = await search_users(query, limit=12)
    ids = _selected.setdefault(tg_id, set())
    lines = [
        design.admin_signature("Select Recipients")[0], design.ADMIN_RULE,
        design.display("SELECT RECIPIENTS"), "",
        design.field("Search", query), "",
    ]
    kb = []
    for row in rows:
        tid = int(row["telegram_id"])
        mark = (_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')) if tid in ids else (_emoji_get('ui.glyph_heavy_plus_sign_e2a5b9', '➕'))
        lines.append(design.bullet("%s %s · %s · %s" % (
            design.status_word(row.get("state"))[0], _user_label(row), tid, row.get("state"),
        )))
        kb.append([InlineKeyboardButton(
            "%s %s · %s" % (mark, _user_label(row), tid),
            callback_data="admin:msg:seltoggle:%s" % tid,
        )])
    if not rows:
        lines.append(design.note("No registered user matches that search."))
    kb.append([InlineKeyboardButton((_emoji_get('ui.done_selecting_e36a5e', '🟢') + " Done Selecting"), callback_data="admin:msg:selected")])
    await _screen(q, "\n".join(lines), msg_nav(kb))


async def select_toggle(q, tg_id, target_id):
    ids = _selected.setdefault(tg_id, set())
    if target_id in ids:
        ids.discard(target_id)
    else:
        ids.add(target_id)
    db = await get_db()
    row = await db.fetchone("SELECT * FROM users WHERE telegram_id=?", (target_id,))
    if row:
        await select_search_results(q, tg_id, str(target_id))
    else:
        await selected_overview(q, tg_id)


async def confirmation_screen(q, tg_id, scope, ids, excluded, reasons, label):
    lines = [
        design.admin_signature("Broadcast Confirmation")[0], design.ADMIN_RULE,
        design.display("BROADCAST CONFIRMATION"), "",
        design.field("Target", label),
        design.field("Intended recipient count", len(ids)),
        design.field("Excluded recipient count", excluded),
        "",
        design.category((_emoji_get('ui.glyph_no_entry_sign_1fee3b', '🚫')), "Exclusion Reasons"),
    ]
    if reasons:
        lines += [design.bullet(r) for r in reasons]
    else:
        lines.append(design.note("No excluded recipients in this scope."))
    lines += ["", design.note("Next you will compose and preview the message before it is sent.")]
    kb = []
    if ids:
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.compose_message_recipients_de8050', '✉️') + " Compose Message (%d recipients)") % len(ids),
            callback_data="admin:msg:bcast:%s" % scope,
        )])
    kb.append([InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:message")])
    await _screen(q, "\n".join(lines), msg_nav(kb))


async def all_eligible_confirm(q, tg_id):
    recipients = await eligible_recipients()
    excluded, reasons = await exclusion_summary()
    ids = [int(r["telegram_id"]) for r in recipients]
    await confirmation_screen(
        q, tg_id, "all", ids, excluded, reasons, "All eligible users",
    )


async def status_menu(q, tg_id):
    db = await get_db()
    lines = [
        design.admin_signature("Message by Account Status")[0], design.ADMIN_RULE,
        design.display("MESSAGE BY ACCOUNT STATUS"), "",
        design.note("Only APPROVED accounts are eligible for broadcasts. Other statuses are shown with their count and exclusion reason."),
        "",
    ]
    kb = []
    for state in STATUS_GROUPS:
        count = await _one(db, "SELECT COUNT(*) c FROM users WHERE state=?", (state,))
        eligible = state in ELIGIBLE_STATES
        glyph, _ = design.status_word(state)
        lines.append(design.bullet("%s %s · %d users · %s" % (
            glyph, state, count, "ELIGIBLE" if eligible else "EXCLUDED (ineligible status)",
        )))
        if eligible and count:
            kb.append([InlineKeyboardButton(
                (_emoji_get('ui.eligible_8038c4', '🏷️') + " %s (%d eligible)") % (state, count),
                callback_data="admin:msg:status:%s" % state,
            )])
    kb.append([InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Message Users'), callback_data="admin:message")])
    await _screen(q, "\n".join(lines), msg_nav(kb, "admin:message"))


async def status_confirm(q, tg_id, state):
    state = state.upper()
    if state in ELIGIBLE_STATES:
        recipients = await eligible_recipients()
        ids = [int(r["telegram_id"]) for r in recipients]
        excluded, reasons = await exclusion_summary()
        await confirmation_screen(q, tg_id, "status:%s" % state, ids, excluded, reasons,
                                  "Account status %s" % state)
        return
    db = await get_db()
    count = await _one(db, "SELECT COUNT(*) c FROM users WHERE state=?", (state,))
    await confirmation_screen(
        q, tg_id, "status:%s" % state, [], count,
        ["%s: %d (account status is not eligible for broadcast)" % (state, count)],
        "Account status %s" % state,
    )


async def group_menu(q, tg_id):
    db = await get_db()
    lines = [
        design.admin_signature("Message by User Group")[0], design.ADMIN_RULE,
        design.display("MESSAGE BY USER GROUP"), "",
        design.note("Groups count only eligible APPROVED accounts."),
        "",
    ]
    return lines


async def group_confirm(q, tg_id, key):
    db = await get_db()
    where = "state='APPROVED'"
    params = []
    label = key
    if key == "administrators":
        rows = await db.fetchall(
            "SELECT u.telegram_id, u.username, u.display_name FROM administrators a "
            "JOIN users u ON u.telegram_id=a.telegram_id WHERE a.active=1 AND u.state='APPROVED'"
        )
        ids = [int(r["telegram_id"]) for r in rows]
        excluded, reasons = await exclusion_summary()
        await confirmation_screen(q, tg_id, "group:%s" % key, ids, excluded, reasons,
                                  "Administrators")
        return
    if key == "new_users":
        cutoff = (await db.fetchone("SELECT datetime('now','-7 days') d") or {}).get("d")
        rows = await db.fetchall(
            "SELECT telegram_id FROM users WHERE state='APPROVED' AND created_at >= ?", (cutoff,),
        )
        label = "New users (last 7 days)"
    elif key == "outstanding_invoices":
        rows = await db.fetchall(
            "SELECT DISTINCT u.telegram_id FROM users u JOIN invoices i ON i.customer_telegram_id=u.telegram_id "
            "WHERE u.state='APPROVED' AND i.balance > 0.004 AND i.status NOT IN ('DRAFT','CANCELLED')"
        )
        label = "Users with outstanding invoices"
    elif key == "active_scanners":
        cutoff = (await db.fetchone("SELECT datetime('now','-30 days') d") or {}).get("d")
        rows = await db.fetchall(
            "SELECT DISTINCT u.telegram_id FROM users u JOIN scan_jobs s ON s.user_telegram_id=u.telegram_id "
            "WHERE u.state='APPROVED' AND s.created_at >= ?", (cutoff,),
        )
        label = "Active scanners (last 30 days)"
    else:
        rows = await db.fetchall("SELECT telegram_id FROM users WHERE state='APPROVED'")
        label = "Approved users"
    ids = [int(r["telegram_id"]) for r in rows]
    excluded, reasons = await exclusion_summary()
    await confirmation_screen(q, tg_id, "group:%s" % key, ids, excluded, reasons, label)


async def group_screen(q, tg_id):
    db = await get_db()
    groups = [
        ("approved_users", "Approved users", "All eligible accounts with APPROVED status."),
        ("administrators", "Administrators", "Active administrators with an approved user account."),
        ("new_users", "New users (last 7 days)", "Accounts registered in the last 7 days."),
        ("active_scanners", "Active scanners (last 30 days)", "Users who ran a scan in the last 30 days."),
        ("outstanding_invoices", "Users with outstanding invoices", "Customers with a positive open invoice balance."),
    ]
    lines = [
        design.admin_signature("Message by User Group")[0], design.ADMIN_RULE,
        design.display("MESSAGE BY USER GROUP"), "",
        design.note("Groups include only eligible APPROVED accounts. Excluded accounts are shown with reasons before sending."),
        "",
    ]
    kb = []
    for key, label, description in groups:
        lines.append(design.category((_emoji_get('ui.glyph_busts_in_silhouette_b5848e', '👥')), label))
        lines.append(design.note(description))
        kb.append([InlineKeyboardButton((_emoji_get('ui.glyph_busts_in_silhouette_b5848e', '👥') + " ") + label, callback_data="admin:msg:group:%s" % key)])
    await _screen(q, "\n".join(lines), msg_nav(kb))


async def broadcast_prompt(q, context, tg_id, scope):
    if not await _permitted(tg_id):
        return
    lines = [
        design.admin_signature("Compose Broadcast")[0], design.ADMIN_RULE,
        design.display("COMPOSE BROADCAST"), "",
        design.field("Target scope", scope),
        design.note("Send the message text as your next message. It will be previewed before sending."),
        design.note("Send /cancel to stop."),
    ]
    if context is not None and getattr(context, "user_data", None) is not None:
        context.user_data["admin_broadcast_scope"] = scope
        context.user_data["admin_msg_mode"] = "broadcast"
        context.user_data.pop("admin_broadcast_text", None)
    await _screen(q, "\n".join(lines), msg_nav([
        [
            InlineKeyboardButton((_emoji_get('ui.attach_photo_a385a9', '📎') + " Attach Photo"), callback_data="admin:msg:bcast_media:photo"),
            InlineKeyboardButton((_emoji_get('ui.attach_document_8064ff', '📎') + " Attach Document"), callback_data="admin:msg:bcast_media:document"),
        ],
        [InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:message")],
    ]))


async def resolve_scope(scope):
    scope = str(scope or "all")
    db = await get_db()
    excluded, reasons = await exclusion_summary()
    if scope == "all":
        rows = await eligible_recipients()
        return [int(r["telegram_id"]) for r in rows], excluded, reasons, "All eligible users"
    if scope.startswith("status:"):
        state = scope.split(":", 1)[1].upper()
        if state not in ELIGIBLE_STATES:
            rows = []
        else:
            rows = await db.fetchall(
                "SELECT telegram_id FROM users WHERE state='APPROVED' ORDER BY id"
            )
        return [int(r["telegram_id"]) for r in rows], excluded, reasons, "Status %s" % state
    if scope.startswith("group:"):
        key = scope.split(":", 1)[1]
        if key == "administrators":
            rows = await db.fetchall(
                "SELECT u.telegram_id FROM administrators a JOIN users u ON u.telegram_id=a.telegram_id "
                "WHERE a.active=1 AND u.state='APPROVED'"
            )
        elif key == "new_users":
            rows = await db.fetchall(
                "SELECT telegram_id FROM users WHERE state='APPROVED' AND created_at >= datetime('now','-7 days')"
            )
        elif key == "active_scanners":
            rows = await db.fetchall(
                "SELECT DISTINCT u.telegram_id FROM users u JOIN scan_jobs s ON s.user_telegram_id=u.telegram_id "
                "WHERE u.state='APPROVED' AND s.created_at >= datetime('now','-30 days')"
            )
        elif key == "outstanding_invoices":
            rows = await db.fetchall(
                "SELECT DISTINCT u.telegram_id FROM users u JOIN invoices i ON i.customer_telegram_id=u.telegram_id "
                "WHERE u.state='APPROVED' AND i.balance > 0.004 AND i.status NOT IN ('DRAFT','CANCELLED')"
            )
        else:
            rows = await db.fetchall("SELECT telegram_id FROM users WHERE state='APPROVED'")
        return [int(r["telegram_id"]) for r in rows], excluded, reasons, "User group %s" % key
    return [], excluded, reasons, scope


async def _selected_eligible(tg_id):
    from security.auth import get_user_state
    ids = sorted(_selected.get(tg_id, set()))
    eligible = []
    excluded_reasons = []
    for tid in ids:
        state = await get_user_state(tid)
        if state in ELIGIBLE_STATES:
            eligible.append(tid)
        else:
            excluded_reasons.append("%s: ineligible or missing account (%s)" % (tid, state or "missing"))
    return eligible, excluded_reasons


async def preview_broadcast(q, context, tg_id, text):
    scope = (context.user_data or {}).get("admin_broadcast_scope") or "all"
    if scope == "selected":
        ids, excluded_reasons = await _selected_eligible(tg_id)
        excluded = len(excluded_reasons)
        reasons = excluded_reasons
        label = "Selected users"
    else:
        ids, excluded, reasons, label = await resolve_scope(scope)
    if context is not None and getattr(context, "user_data", None) is not None:
        context.user_data["admin_broadcast_text"] = text
    lines = [
        design.admin_signature("Broadcast Preview")[0], design.ADMIN_RULE,
        design.display("BROADCAST PREVIEW"), "",
        design.field("Target", label),
        design.field("Intended recipients", len(ids)),
        design.field("Excluded recipients", excluded),
        design.field("Message length", len(text)),
        "",
        design.category((_emoji_get('ui.glyph_eye_19afd5', '👁️')), "Message Preview"),
        text[:1200],
        "",
        design.note("Confirm to send. Every recipient delivery result is recorded."),
    ]
    kb = []
    if ids:
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.confirm_send_recipients_a17df2', '✅') + " Confirm & Send to %d Recipients") % len(ids),
            callback_data="admin:msg:bcast_send",
        )])
    kb.append([
        InlineKeyboardButton((_emoji_get('ui.attach_photo_a385a9', '📎') + " Attach Photo"), callback_data="admin:msg:bcast_media:photo"),
        InlineKeyboardButton((_emoji_get('ui.attach_document_8064ff', '📎') + " Attach Document"), callback_data="admin:msg:bcast_media:document"),
    ])
    kb.append([InlineKeyboardButton((_emoji_get('ui.edit_message_f4852a', '✏️') + " Edit Message"), callback_data="admin:msg:bcast:%s" % scope)])
    kb.append([InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:message")])
    await _screen(q, "\n".join(lines), msg_nav(kb))


async def preview_broadcast_media(update, context, tg_id):
    """Preview an uploaded photo/document before it is broadcast."""
    data = context.user_data if context is not None and getattr(context, "user_data", None) is not None else {}
    kind = data.pop("admin_broadcast_media", None) or "document"
    message = update.effective_message
    document = getattr(message, "document", None)
    photo = (getattr(message, "photo", None) or [None])[-1]
    is_photo = photo is not None and (kind == "photo" or document is None)
    media = photo if is_photo else (document or photo)
    if media is None or not getattr(media, "file_id", None):
        await message.reply_text(
            render("\n".join([
                design.category((_emoji_get('ui.glyph_paperclip_99ccc3', '📎')), "Broadcast Attachment"), "",
                design.warning("Send a photo or document, or send /cancel."),
            ])), parse_mode="HTML",
        )
        data["admin_broadcast_media"] = kind
        return False
    filename = "photo.jpg" if is_photo else (getattr(media, "file_name", None) or "document")
    caption = str(getattr(message, "caption", None) or "").strip()[:1000]
    scope = data.get("admin_broadcast_scope") or "all"
    if scope == "selected":
        ids, reasons = await _selected_eligible(tg_id)
        excluded = len(reasons)
        label = "Selected users"
    else:
        ids, excluded, reasons, label = await resolve_scope(scope)
    data["admin_broadcast_media_payload"] = {
        "kind": "photo" if is_photo else "document",
        "file_id": str(media.file_id),
        "filename": str(filename)[:240],
        "caption": caption,
    }
    lines = [
        design.admin_signature("Broadcast Attachment Preview")[0], design.ADMIN_RULE,
        design.display("BROADCAST ATTACHMENT PREVIEW"), "",
        design.field("Target", label),
        design.field("Intended recipients", len(ids)),
        design.field("Excluded recipients", excluded),
        design.field("Message type", "PHOTO" if is_photo else "DOCUMENT"),
        design.field("File name", filename),
        design.field("Caption", caption or "(no caption)"),
        "",
        design.note("Confirm to send. Every recipient delivery result is recorded."),
    ]
    kb = []
    if ids:
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.confirm_send_recipients_a17df2', '✅') + " Confirm & Send to %d Recipients") % len(ids),
            callback_data="admin:msg:bcast_media_send",
        )])
    kb.append([
        InlineKeyboardButton((_emoji_get('ui.replace_photo_f03920', '📎') + " Replace Photo"), callback_data="admin:msg:bcast_media:photo"),
        InlineKeyboardButton((_emoji_get('ui.replace_document_bd6dc5', '📎') + " Replace Document"), callback_data="admin:msg:bcast_media:document"),
    ])
    kb.append([InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:message")])
    await message.reply_text(
        render("\n".join(lines)), parse_mode="HTML",
        reply_markup=msg_nav(kb, "admin:message"),
    )
    return True


async def send_broadcast_media(q, context, tg_id):
    """Send the confirmed photo/document broadcast to every eligible recipient."""
    if not await _permitted(tg_id):
        return
    data = (context.user_data or {}) if context is not None else {}
    payload = data.get("admin_broadcast_media_payload")
    scope = data.get("admin_broadcast_scope") or "all"
    if not payload or not payload.get("file_id"):
        await _screen(q, "\n".join([
            design.category(design.GLYPH["warning"], "No Attachment Prepared"), "",
            design.note("Attach a photo or document before sending."),
        ]), msg_nav([[InlineKeyboardButton((_emoji_get('ui.message_users_7d9edf', '❌') + " Message Users"), callback_data="admin:message")]]))
        return
    if scope == "selected":
        ids, reasons = await _selected_eligible(tg_id)
        excluded = len(reasons)
        label = "Selected users"
    else:
        ids, excluded, reasons, label = await resolve_scope(scope)
    db = await get_db()
    broadcast_id = new_id("BC")
    now = now_iso()
    is_photo = payload.get("kind") == "photo"
    msg_type = "PHOTO" if is_photo else "DOCUMENT"
    filename = str(payload.get("filename") or ("photo.jpg" if is_photo else "document"))
    caption = str(payload.get("caption") or "")
    await db.insert("admin_message_batches", {
        "broadcast_id": broadcast_id, "admin_telegram_id": tg_id, "scope": scope,
        "subject": None, "message_text": (caption or filename)[:3500],
        "message_type": msg_type,
        "intended": len(ids), "excluded": excluded,
        "excluded_reasons": "; ".join(reasons or [])[:2000],
        "delivered": 0, "failed": 0, "pending": len(ids), "created_at": now,
    })
    bot = getattr(context, "bot", None) if context is not None else None
    delivered = failed = 0
    final_caption = (
        (caption + "\n\n" if caption else "")
        + (_emoji_get('ui.deizzen_hostintel_powered_deizzen_001_248c01', '⚡') + " DEIZZEN HOSTINTEL · POWERED BY DEIZZEN 001")
    )[:1024]
    for recipient in ids:
        row = await record_delivery(
            tg_id, recipient, message_text=caption or filename,
            document_name=filename, document_type=msg_type,
            document_file_id=payload.get("file_id"), attempts=1,
        )
        delivery_id = row["delivery_id"]
        await db.update("admin_messages", {"broadcast_id": broadcast_id},
                        "delivery_id=?", (delivery_id,))
        if bot is None:
            await update_delivery(delivery_id, "FAILED", error="Telegram bot is not available.")
            failed += 1
            continue
        try:
            if is_photo:
                sent = await bot.send_photo(
                    chat_id=recipient, photo=payload["file_id"], caption=final_caption,
                )
            else:
                sent = await bot.send_document(
                    chat_id=recipient, document=payload["file_id"], caption=final_caption,
                )
            await update_delivery(delivery_id, "DELIVERED",
                                  telegram_message_id=getattr(sent, "message_id", None))
            try:
                from notifications.centre import SYSTEM, add
                await add(recipient, SYSTEM, "admin_message",
                          subject="Attachment from the administrator",
                          detail=(caption or filename)[:240],
                          dedupe_key="admin_message:%s" % delivery_id)
            except Exception as e:
                logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
            delivered += 1
        except Exception as e:
            await update_delivery(delivery_id, "FAILED", error=str(e)[:300])
            failed += 1
    await db.update("admin_message_batches", {
        "delivered": delivered, "failed": failed, "pending": 0, "finished_at": now_iso(),
    }, "broadcast_id=?", (broadcast_id,))
    await log_audit(tg_id, "message_broadcast", "broadcast", broadcast_id,
                    "scope=%s type=%s intended=%d excluded=%d delivered=%d failed=%d" % (
                        label, msg_type, len(ids), excluded, delivered, failed,
                    ))
    if context is not None and getattr(context, "user_data", None) is not None:
        context.user_data.pop("admin_broadcast_media_payload", None)
        context.user_data.pop("admin_broadcast_media", None)
        context.user_data.pop("admin_broadcast_scope", None)
        context.user_data.pop("admin_broadcast_text", None)
    lines = [
        design.admin_signature("Broadcast Complete")[0], design.ADMIN_RULE,
        design.display("BROADCAST RESULT"), "",
        design.field("Broadcast reference", broadcast_id),
        design.field("Message type", msg_type),
        design.field("Target", label),
        design.field("Intended recipients", len(ids)),
        design.field("Excluded recipients", excluded),
        design.field("Delivered", delivered),
        design.field("Failed", failed),
        "",
        design.note("DELIVERED means Telegram accepted the message. Inspect failed deliveries in Message History."),
    ]
    await _screen(q, "\n".join(lines), msg_nav([
        [InlineKeyboardButton((_emoji_get('ui.message_history_fb62b5', '📜') + " Message History"), callback_data="admin:msg:batches")],
        [InlineKeyboardButton((_emoji_get('status.failed', '⚠️') + " Failed Deliveries"), callback_data="admin:msg:history:failed")],
    ], "admin:message"))


async def send_broadcast(q, context, tg_id):
    if not await _permitted(tg_id):
        return
    data = (context.user_data or {}) if context is not None else {}
    scope = data.get("admin_broadcast_scope") or "all"
    text = data.get("admin_broadcast_text")
    if not text:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["warning"], "No Message Composed"), "",
            design.note("Compose a message before sending."),
        ]), msg_nav([[InlineKeyboardButton((_emoji_get('ui.compose_a47123', '✉️') + " Compose"), callback_data="admin:msg:bcast:%s" % scope)]]))
        return
    if scope == "selected":
        ids, reasons = await _selected_eligible(tg_id)
        excluded = len(reasons)
        label = "Selected users"
    else:
        ids, excluded, reasons, label = await resolve_scope(scope)
    db = await get_db()
    broadcast_id = new_id("BC")
    now = now_iso()
    await db.insert("admin_message_batches", {
        "broadcast_id": broadcast_id, "admin_telegram_id": tg_id, "scope": scope,
        "subject": None, "message_text": text[:3500], "message_type": "TEXT",
        "intended": len(ids), "excluded": excluded,
        "excluded_reasons": "; ".join(reasons)[:2000],
        "delivered": 0, "failed": 0, "pending": len(ids), "created_at": now,
    })
    bot = getattr(context, "bot", None) if context is not None else None
    delivered = failed = 0
    body = ((_emoji_get('ui.message_deizzen_hostintel_administrator_n_1959c3', '📩') + " Message from the DEIZZEN HOSTINTEL administrator\n\n") + text
            + ("\n\n" + _emoji_get('ui.powered_deizzen_001_30ab6b', '⚡') + " POWERED BY DEIZZEN 001"))[:4096]
    for recipient in ids:
        delivery_id = "MSG-" + uuid.uuid4().hex[:12]
        msg_row = {
            "delivery_id": delivery_id, "admin_telegram_id": tg_id,
            "recipient_telegram_id": recipient, "message_text": text[:3500],
            "status": "PENDING", "attempts": 1, "created_at": now,
            "broadcast_id": broadcast_id, "message_type": "TEXT",
        }
        await db.insert("admin_messages", msg_row)
        if bot is None:
            await update_delivery(delivery_id, "FAILED", error="Telegram bot is not available.")
            failed += 1
            continue
        try:
            sent = await bot.send_message(chat_id=recipient, text=body)
            await update_delivery(delivery_id, "DELIVERED",
                                  telegram_message_id=getattr(sent, "message_id", None))
            try:
                from notifications.centre import SYSTEM, add
                await add(recipient, SYSTEM, "admin_message", subject="Message from the administrator",
                          detail=text[:240], dedupe_key="admin_message:%s" % delivery_id)
            except Exception as e:
                logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
            delivered += 1
        except Exception as e:
            await update_delivery(delivery_id, "FAILED", error=str(e)[:300])
            failed += 1
    await db.update("admin_message_batches", {
        "delivered": delivered, "failed": failed, "pending": 0, "finished_at": now_iso(),
    }, "broadcast_id=?", (broadcast_id,))
    await log_audit(tg_id, "message_broadcast", "broadcast", broadcast_id,
                    "scope=%s intended=%d excluded=%d delivered=%d failed=%d" % (
                        label, len(ids), excluded, delivered, failed,
                    ))
    if context is not None and getattr(context, "user_data", None) is not None:
        context.user_data.pop("admin_broadcast_text", None)
        context.user_data.pop("admin_broadcast_scope", None)
    lines = [
        design.admin_signature("Broadcast Complete")[0], design.ADMIN_RULE,
        design.display("BROADCAST RESULT"), "",
        design.field("Broadcast reference", broadcast_id),
        design.field("Target", label),
        design.field("Intended recipients", len(ids)),
        design.field("Excluded recipients", excluded),
        design.field("Delivered", delivered),
        design.field("Failed", failed),
        "",
        design.note("DELIVERED means Telegram accepted the message. Inspect failed deliveries in Message History."),
    ]
    await _screen(q, "\n".join(lines), msg_nav([
        [InlineKeyboardButton((_emoji_get('ui.message_history_fb62b5', '📜') + " Message History"), callback_data="admin:msg:batches")],
        [InlineKeyboardButton((_emoji_get('status.failed', '⚠️') + " Failed Deliveries"), callback_data="admin:msg:history:failed")],
    ], "admin:message"))


async def batches_screen(q, tg_id, page=1):
    db = await get_db()
    batches = await db.fetchall("SELECT * FROM admin_message_batches ORDER BY id DESC LIMIT 20")
    singles = await _one(db, "SELECT COUNT(*) c FROM admin_messages WHERE broadcast_id IS NULL")
    lines = [
        design.admin_signature("Message History")[0], design.ADMIN_RULE,
        design.display("MESSAGE HISTORY"), "",
        design.field("Broadcast batches", len(batches)),
        design.field("Single-recipient messages", singles),
        "",
    ]
    kb = []
    if not batches:
        lines.append(design.note("No broadcast batches have been sent yet."))
    for row in batches:
        lines.append(design.bullet("%s · sender %s · scope %s · intended %s · delivered %s · failed %s · %s" % (
            row.get("broadcast_id"), row.get("admin_telegram_id"), row.get("scope"),
            row.get("intended"), row.get("delivered"), row.get("failed"),
            str(row.get("created_at") or "")[:19],
        )))
        lines.append(design.note("  type %s · excluded %s%s · content: %s" % (
            row.get("message_type"), row.get("excluded"),
            (" · reasons: " + str(row.get("excluded_reasons"))[:120]) if row.get("excluded_reasons") else "",
            str(row.get("message_text") or "")[:160],
        )))
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.delivered_7b4371', '📨') + " %s · %s delivered") % (row.get("broadcast_id"), row.get("delivered")),
            callback_data="admin:msg:batch:%s" % row.get("broadcast_id"),
        )])
    kb.append([InlineKeyboardButton((_emoji_get('ui.individual_delivery_records_56996b', '📜') + " Individual Delivery Records"), callback_data="admin:msg:history")])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:notifications", kb) if False else msg_nav(kb))


async def batch_detail(q, tg_id, broadcast_id):
    db = await get_db()
    batch = await db.fetchone("SELECT * FROM admin_message_batches WHERE broadcast_id=?", (broadcast_id,))
    if not batch:
        await batches_screen(q, tg_id)
        return
    rows = await db.fetchall(
        "SELECT * FROM admin_messages WHERE broadcast_id=? ORDER BY id", (broadcast_id,),
    )
    lines = [
        design.admin_signature("Broadcast Detail")[0], design.ADMIN_RULE,
        design.display("BROADCAST DETAIL"), "",
        design.field("Broadcast reference", broadcast_id),
        design.field("Sender administrator", batch.get("admin_telegram_id")),
        design.field("Scope", batch.get("scope")),
        design.field("Message type", batch.get("message_type")),
        design.field("Created", str(batch.get("created_at") or "")[:19]),
        design.field("Recipient count", batch.get("intended")),
        design.field("Excluded count", batch.get("excluded")),
        design.field("Delivered", batch.get("delivered")),
        design.field("Failed", batch.get("failed")),
        "",
        design.field("Content", str(batch.get("message_text") or "")[:500]),
        "",
        design.category((_emoji_get('ui.glyph_incoming_envelope_3bebbb', '📨')), "Recipient-Level Results"),
    ]
    kb = []
    for row in rows:
        glyph, _ = design.status_word(row.get("status"))
        lines.append(design.bullet("%s %s · recipient %s · %s%s" % (
            glyph, row.get("delivery_id"), row.get("recipient_telegram_id"),
            row.get("status"),
            (" · error: " + str(row.get("error"))[:100]) if row.get("error") else "",
        )))
        if str(row.get("status") or "").upper() == "FAILED":
            kb.append([InlineKeyboardButton(
                (_emoji_get('ui.retry_0ce9f5', '🔁') + " Retry %s") % row.get("delivery_id"),
                callback_data="admin:msg:retry:%s" % row.get("delivery_id"),
            )])
    kb.append([InlineKeyboardButton((_emoji_get('ui.message_history_fb62b5', '📜') + " Message History"), callback_data="admin:msg:batches")])
    await _screen(q, "\n".join(lines), msg_nav(kb, "admin:message"))


async def templates_screen(q, tg_id):
    await ensure_templates()
    db = await get_db()
    rows = await db.fetchall("SELECT * FROM admin_message_templates ORDER BY id")
    lines = [
        design.admin_signature("Saved Templates")[0], design.ADMIN_RULE,
        design.display("SAVED TEMPLATES"), "",
        design.note("Save reusable broadcast message content."),
        "",
    ]
    kb = [[InlineKeyboardButton((_emoji_get('ui.add_template_5b43a2', '➕') + " Add Template"), callback_data="admin:msg:tpl:add")]]
    for row in rows:
        lines.append(design.bullet("%s %s · %s · %s" % (
            (_emoji_get('ui.glyph_large_green_circle_5bbab2', '🟢')) if row.get("active") else (_emoji_get('ui.glyph_medium_white_circle_ab075e', '⚪')), row.get("template_id"),
            row.get("name"), "ACTIVE" if row.get("active") else "INACTIVE",
        )))
        lines.append(design.note("  subject: %s" % (row.get("subject") or "-")))
        lines.append(design.note("  " + str(row.get("body") or "")[:240]))
        kb.append([
            InlineKeyboardButton((_emoji_get('ui.use_ee322e', '✉️') + " Use"), callback_data="admin:msg:tpl:use:%s" % row.get("template_id")),
            InlineKeyboardButton(
                (_emoji_get('ui.disable_491938', '⏸️') + " Disable") if row.get("active") else "▶️ Enable",
                callback_data="admin:msg:tpl:toggle:%s" % row.get("template_id"),
            ),
        ])
    await _screen(q, "\n".join(lines), msg_nav(kb, "admin:message"))


async def template_add_prompt(q):
    lines = [
        design.admin_signature("Add Message Template")[0], design.ADMIN_RULE,
        design.display("ADD MESSAGE TEMPLATE"), "",
        design.field("Format", "template_id | name | subject | body"),
        design.note("Example: outage | Service outage | Service outage notice | Scans are paused."),
        design.note("Send /cancel to stop."),
    ]
    await _screen(q, "\n".join(lines), msg_nav([[InlineKeyboardButton(
        ("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:msg:templates",
    )]]))


async def save_template(tg_id, raw):
    parts = [p.strip() for p in str(raw or "").split("|", 3)]
    if len(parts) < 4 or not parts[0] or not parts[3]:
        raise ValueError("Send: template_id | name | subject | body")
    tid = re_safe(parts[0])
    if not tid:
        raise ValueError("Template ID must use letters, numbers, dots or dashes.")
    db = await get_db()
    existing = await db.fetchone("SELECT id FROM admin_message_templates WHERE template_id=?", (tid,))
    now = now_iso()
    if existing:
        await db.update("admin_message_templates", {
            "name": parts[1][:120], "subject": parts[2][:160], "body": parts[3][:3500],
            "active": 1, "updated_at": now,
        }, "template_id=?", (tid,))
    else:
        await db.insert("admin_message_templates", {
            "template_id": tid, "name": parts[1][:120], "subject": parts[2][:160],
            "body": parts[3][:3500], "active": 1, "created_by": tg_id,
            "created_at": now, "updated_at": now,
        })
    await log_audit(tg_id, "message_template_saved", "template", tid, parts[1])
    return tid


def re_safe(value):
    import re
    return re.sub(r"[^A-Za-z0-9._-]", "", str(value or ""))[:60]


async def template_toggle(q, tg_id, template_id):
    db = await get_db()
    row = await db.fetchone("SELECT * FROM admin_message_templates WHERE template_id=?", (template_id,))
    if row:
        await db.update("admin_message_templates", {
            "active": 0 if row.get("active") else 1, "updated_at": now_iso(),
        }, "template_id=?", (template_id,))
        await log_audit(tg_id, "message_template_toggled", "template", template_id,
                        "active=%d" % (0 if row.get("active") else 1))
    await templates_screen(q, tg_id)


async def template_use(q, context, tg_id, template_id):
    db = await get_db()
    row = await db.fetchone("SELECT * FROM admin_message_templates WHERE template_id=?", (template_id,))
    if not row or not row.get("active"):
        await templates_screen(q, tg_id)
        return
    if context is not None and getattr(context, "user_data", None) is not None:
        context.user_data["admin_broadcast_scope"] = "all"
        context.user_data["admin_broadcast_text"] = str(row.get("body") or "")
    ids = [int(r["telegram_id"]) for r in await eligible_recipients()]
    excluded, reasons = await exclusion_summary()
    lines = [
        design.admin_signature("Template Broadcast Preview")[0], design.ADMIN_RULE,
        design.display("TEMPLATE BROADCAST PREVIEW"), "",
        design.field("Template", row.get("name")),
        design.field("Target", "All eligible users"),
        design.field("Intended recipients", len(ids)),
        design.field("Excluded recipients", excluded),
        "",
        design.category((_emoji_get('ui.glyph_eye_19afd5', '👁️')), "Message Preview"),
        str(row.get("body") or "")[:1200],
    ]
    kb = []
    if ids:
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.confirm_send_recipients_a17df2', '✅') + " Confirm & Send to %d Recipients") % len(ids),
            callback_data="admin:msg:bcast_send",
        )])
    kb.append([InlineKeyboardButton((_emoji_get('ui.edit_message_f4852a', '✏️') + " Edit Message"), callback_data="admin:msg:bcast:all")])
    kb.append([InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:msg:templates")])
    await _screen(q, "\n".join(lines), msg_nav(kb, "admin:message"))


_report_locks = {}


def _report_ud(context):
    if context is not None and getattr(context, "user_data", None) is not None:
        return context.user_data
    return {}


async def _report_accessible(tg_id, row):
    """Only an admin's own reports, other administrators' reports, or the
    primary owner's archive may be selected for a broadcast.  A normal user's
    private report can never be exposed through this workflow."""
    if not row:
        return False
    owner = row.get("owner_telegram_id")
    if owner in (None, "", tg_id):
        return True
    try:
        # Another administrator's report is allowed; a normal user's private
        # report is never exposed, even to the primary owner by role alone.
        return bool(owner) and await is_admin(owner)
    except Exception:
        return False


async def report_picker(q, tg_id, page=1):
    """Step 1 — select an available stored report from the archive."""
    if not await _permitted(tg_id):
        return
    db = await get_db()
    rows = await db.fetchall(
        "SELECT * FROM report_records WHERE status='READY' ORDER BY id DESC LIMIT 100"
    )
    accessible = [r for r in rows if await _report_accessible(tg_id, r)]
    lines = [
        design.admin_signature("Broadcast Stored Report")[0], design.ADMIN_RULE,
        design.display("SELECT STORED REPORT"), "",
        design.note("Choose a stored report. The actual report file is delivered as a Telegram document."),
        design.field("Available reports", len(accessible)), "",
    ]
    kb = []
    for row in accessible[:12]:
        lines.append(design.bullet("%s · %s · %s · %s" % (
            row.get("report_id"), row.get("report_type"), row.get("format"),
            row.get("filename") or row.get("reference") or "-",
        )))
        kb.append([InlineKeyboardButton(
            "%s · %s" % (row.get("report_id"), str(row.get("report_type") or "")[:24]),
            callback_data="admin:msg:report_pick:%s" % row.get("report_id"),
        )])
    if not accessible:
        lines.append(design.note("No stored reports are available for broadcast."))
    kb.append([InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:message")])
    await _screen(q, "\n".join(lines), msg_nav(kb))


async def select_broadcast_report(q, context, tg_id, report_id):
    """Verify report existence/ownership and start scope selection."""
    if not await _permitted(tg_id):
        return
    from reports.generation import load_report_file
    db = await get_db()
    row = await db.fetchone("SELECT * FROM report_records WHERE report_id=?", (report_id,))
    if not row or str(row.get("status") or "").upper() != "READY":
        await _screen(q, "\n".join([
            design.admin_signature("Broadcast Stored Report")[0], design.ADMIN_RULE,
            design.display("REPORT NOT AVAILABLE"), "",
            design.warning("The selected report is missing or is not READY."),
        ]), msg_nav([[InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Choose Report'), callback_data="admin:msg:report")]]))
        return
    if not await _report_accessible(tg_id, row):
        await log_audit(tg_id, "report_broadcast_denied", "report", report_id,
                        "Report ownership check failed", severity="WARNING")
        await _screen(q, "\n".join([
            design.admin_signature("Broadcast Stored Report")[0], design.ADMIN_RULE,
            design.display("REPORT ACCESS DENIED"), "",
            design.warning("This report belongs to another user and cannot be broadcast."),
        ]), msg_nav([[InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Choose Report'), callback_data="admin:msg:report")]]))
        return
    doc, filename, rtype = await load_report_file(row)
    if not doc:
        await _screen(q, "\n".join([
            design.admin_signature("Broadcast Stored Report")[0], design.ADMIN_RULE,
            design.display("REPORT FILE UNAVAILABLE"), "",
            design.field("Report", report_id),
            design.warning("The stored report file is missing and cannot be regenerated from its archive reference."),
        ]), msg_nav([[InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Choose Report'), callback_data="admin:msg:report")]]))
        return
    ud = _report_ud(context)
    ud["admin_broadcast_report"] = {
        "report_id": row.get("report_id"),
        "reference": row.get("reference"),
        "filename": filename or row.get("filename") or "report.pdf",
        "format": str(row.get("format") or "pdf").lower(),
        "report_type": rtype or row.get("report_type"),
        "idempotency_key": new_id("BCID"),
    }
    ud.pop("admin_broadcast_scope", None)
    await report_scope_menu(q, context, tg_id)


async def report_scope_menu(q, context, tg_id, note=None):
    """Step 2 — select single, selected, all or filtered recipients."""
    if not await _permitted(tg_id):
        return
    ud = _report_ud(context)
    payload = ud.get("admin_broadcast_report")
    if not payload:
        return await report_picker(q, tg_id)
    lines = [
        design.admin_signature("Broadcast Stored Report")[0], design.ADMIN_RULE,
        design.display("REPORT RECIPIENT SCOPE"), "",
        design.field("Report", payload.get("report_id")),
        design.field("Report type", payload.get("report_type")),
        design.field("Reference", payload.get("reference")),
        design.field("Format", str(payload.get("format") or "").upper()),
        "",
        design.note("Only APPROVED, non-restricted accounts are eligible. Excluded counts are shown before sending."),
    ]
    if note:
        lines.append(design.warning(note))
    kb = [
        [InlineKeyboardButton((_emoji_get('ui.one_user_e61d5c', '👤') + " One User"), callback_data="admin:msg:report_scope:user"),
         InlineKeyboardButton((_emoji_get('ui.selected_users_91e71d', '👥') + " Selected Users"), callback_data="admin:msg:report_scope:selected")],
        [InlineKeyboardButton((_emoji_get('ui.all_eligible_users_e6ed25', '📢') + " All Eligible Users"), callback_data="admin:msg:report_scope:all")],
    ]
    for state in STATUS_GROUPS:
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.status_312cf8', '🏷️') + " Status: %s") % state, callback_data="admin:msg:report_scope:status:%s" % state,
        )])
    for key, label in (
        ("approved_users", "Approved users"), ("administrators", "Administrators"),
        ("new_users", "New users (last 7 days)"),
        ("active_scanners", "Active scanners (last 30 days)"),
        ("outstanding_invoices", "Users with outstanding invoices"),
    ):
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.group_16b2a3', '👥') + " Group: %s") % label, callback_data="admin:msg:report_scope:group:%s" % key,
        )])
    kb.append([
        InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Change Report'), callback_data="admin:msg:report"),
        InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:message"),
    ])
    await _screen(q, "\n".join(lines), msg_nav(kb))


async def _report_scope_recipients(scope, admin_id=None):
    """Resolve a report broadcast scope to eligible ids and exclusion detail."""
    from security.auth import expire_suspensions, get_user_state
    db = await get_db()
    await expire_suspensions()
    scope = str(scope or "all")
    eligible, excluded = [], 0
    reasons = []
    if scope == "selected":
        ids = sorted(_selected.get(admin_id, set()))
        for tid in ids:
            state = await get_user_state(tid)
            if state in ELIGIBLE_STATES:
                eligible.append(int(tid))
            else:
                excluded += 1
                reasons.append("%s: %s" % (tid, state or "missing account"))
        return eligible, excluded, reasons, "Selected users"
    if scope.startswith("user:"):
        try:
            tid = int(scope.split(":", 1)[1])
        except ValueError:
            return [], 1, ["Invalid Telegram ID"], "One user"
        state = await get_user_state(tid)
        if state in ELIGIBLE_STATES:
            return [tid], 0, [], "User %s" % tid
        return [], 1, ["%s: %s" % (tid, state or "missing account")], "User %s" % tid
    if scope == "all":
        rows = await db.fetchall("SELECT telegram_id FROM users ORDER BY id ASC")
        for row in rows:
            tid = int(row["telegram_id"])
            state = await get_user_state(tid)
            if state in ELIGIBLE_STATES:
                eligible.append(tid)
            else:
                excluded += 1
                reasons.append("%s: %s" % (tid, state or "missing account"))
        return eligible, excluded, reasons, "All eligible users"
    if scope.startswith("status:"):
        wanted = scope.split(":", 1)[1].upper()
        rows = await db.fetchall("SELECT telegram_id FROM users")
        for row in rows:
            tid = int(row["telegram_id"])
            state = await get_user_state(tid)
            if wanted in ELIGIBLE_STATES and state in ELIGIBLE_STATES:
                eligible.append(tid)
            elif state == wanted:
                excluded += 1
                reasons.append("%s: status %s is not eligible for broadcast" % (tid, state))
        return eligible, excluded, reasons, "Account status %s" % wanted
    if scope.startswith("group:"):
        ids, excluded, reasons, label = await resolve_scope(scope)
        for tid in ids:
            if await get_user_state(tid) in ELIGIBLE_STATES:
                eligible.append(int(tid))
            else:
                excluded += 1
        return eligible, excluded, reasons, label
    return [], 1, ["Unknown recipient scope"], str(scope)


async def preview_broadcast_report(q, context, tg_id, scope):
    """Step 3 — preview recipient count and report before confirmation."""
    if not await _permitted(tg_id):
        return
    from reports.generation import load_report_file
    ud = _report_ud(context)
    payload = ud.get("admin_broadcast_report")
    if not payload:
        return await report_picker(q, tg_id)
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM report_records WHERE report_id=?", (payload.get("report_id"),),
    )
    if not row or str(row.get("status") or "").upper() != "READY" or not await _report_accessible(tg_id, row):
        ud.pop("admin_broadcast_report", None)
        return await report_picker(q, tg_id)
    if scope == "user":
        ud["admin_msg_mode"] = "report_user"
        ud["admin_broadcast_scope"] = "user"
        lines = [
            design.admin_signature("Report Recipient")[0], design.ADMIN_RULE,
            design.display("MESSAGE ONE USER"), "",
            design.field("Report", payload.get("report_id")),
            design.note("Send the Telegram ID of the single recipient."),
            design.note("Send /cancel to stop."),
        ]
        await _screen(q, "\n".join(lines), msg_nav([[InlineKeyboardButton(
            ("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:msg:report_scope_menu",
        )]]))
        return
    ids, excluded, reasons, label = await _report_scope_recipients(scope, tg_id)
    doc, filename, rtype = await load_report_file(row)
    if not doc:
        await _screen(q, "\n".join([
            design.admin_signature("Report Broadcast Preview")[0], design.ADMIN_RULE,
            design.display("REPORT FILE UNAVAILABLE"), "",
            design.warning("The report file is missing and could not be regenerated."),
        ]), msg_nav([[InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Choose Report'), callback_data="admin:msg:report")]]))
        return
    payload["filename"] = filename or payload.get("filename")
    payload["report_type"] = rtype or payload.get("report_type")
    ud["admin_broadcast_report"] = payload
    ud["admin_broadcast_scope"] = scope
    ud["admin_broadcast_scope_label"] = label
    lines = [
        design.admin_signature("Report Broadcast Preview")[0], design.ADMIN_RULE,
        design.display("REPORT BROADCAST PREVIEW"), "",
        design.field("Report reference", payload.get("report_id")),
        design.field("Report type", payload.get("report_type")),
        design.field("Source reference", payload.get("reference") or "-"),
        design.field("Format", str(payload.get("format") or "").upper()),
        design.field("File name", payload.get("filename")),
        design.field("Target", label),
        design.field("Intended recipients", len(ids)),
        design.field("Excluded recipients", excluded),
        "",
        design.note("The actual report file will be sent as a Telegram document. DELIVERED means Telegram accepted the message, not that it was read."),
    ]
    if reasons:
        lines.append(design.note("Exclusions: " + "; ".join(str(r) for r in reasons[:8])[:500]))
    kb = []
    if ids:
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.confirm_send_report_recipients_e8341e', '✅') + " Confirm & Send Report to %d Recipients") % len(ids),
            callback_data="admin:msg:report_send",
        )])
    kb.append([
        InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Change Scope'), callback_data="admin:msg:report_scope_menu"),
        InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:message"),
    ])
    await _screen(q, "\n".join(lines), msg_nav(kb))


async def send_broadcast_report(q, context, tg_id):
    """Step 4 — deliver the confirmed report file and record every result."""
    if not await _permitted(tg_id):
        return
    from reports.generation import load_report_file
    ud = _report_ud(context)
    payload = ud.get("admin_broadcast_report")
    if not payload or not payload.get("idempotency_key"):
        await _screen(q, "\n".join([
            design.category(design.GLYPH["warning"], "No Report Prepared"),
            "",
            design.note("Select a stored report and preview it before sending. A repeated confirmation does not send twice."),
        ]), msg_nav([[InlineKeyboardButton((_emoji_get('reports.generate', '📄') + " Choose Report"), callback_data="admin:msg:report")]]))
        return
    key = payload["idempotency_key"]
    lock = _report_locks.setdefault((tg_id, key), asyncio.Lock())
    async with lock:
        payload = ud.get("admin_broadcast_report")
        if not payload or payload.get("idempotency_key") != key:
            await _screen(q, "\n".join([
                design.category(design.GLYPH["done"], "Report Broadcast Already Processed"), "",
                design.note("This confirmation was already processed. No duplicate was sent."),
            ]), msg_nav([[InlineKeyboardButton((_emoji_get('ui.message_history_fb62b5', '📜') + " Message History"), callback_data="admin:msg:batches")]]))
            return
        scope = ud.get("admin_broadcast_scope") or "all"
        label = ud.get("admin_broadcast_scope_label") or scope
        # Consume before any await that reaches Telegram.  Repeated or
        # simultaneous confirmation callbacks find no pending report.
        ud.pop("admin_broadcast_report", None)
        ud.pop("admin_broadcast_scope", None)
        ud.pop("admin_broadcast_scope_label", None)
        db = await get_db()
        row = await db.fetchone(
            "SELECT * FROM report_records WHERE report_id=?", (payload.get("report_id"),),
        )
        if not row or str(row.get("status") or "").upper() != "READY" or not await _report_accessible(tg_id, row):
            await _screen(q, "\n".join([
                design.category(design.GLYPH["denied"], "Report Not Available"), "",
                design.warning("The selected report is no longer available. Nothing was sent."),
            ]), msg_nav([[InlineKeyboardButton((_emoji_get('reports.generate', '📄') + " Choose Report"), callback_data="admin:msg:report")]]))
            return
        doc, filename, rtype = await load_report_file(row)
        if not doc:
            await _screen(q, "\n".join([
                design.category(design.GLYPH["warning"], "Report File Unavailable"), "",
                design.warning("The report file is missing and could not be regenerated. Nothing was sent."),
            ]), msg_nav([[InlineKeyboardButton((_emoji_get('reports.generate', '📄') + " Choose Report"), callback_data="admin:msg:report")]]))
            return
        ids, excluded, reasons, label = await _report_scope_recipients(scope, tg_id)
        broadcast_id = new_id("BC")
        now = now_iso()
        filename = filename or payload.get("filename") or "report.pdf"
        caption = ("%s report · %s" % (rtype or row.get("report_type") or "Stored", payload.get("reference") or row.get("reference") or ""))[:1000]
        try:
            await db.insert("admin_message_batches", {
                "broadcast_id": broadcast_id, "admin_telegram_id": tg_id, "scope": scope,
                "subject": "Stored report broadcast",
                "message_text": caption, "message_type": "REPORT",
                "intended": len(ids), "excluded": excluded,
                "excluded_reasons": "; ".join(str(r) for r in reasons or [])[:2000],
                "delivered": 0, "failed": 0, "pending": len(ids),
                "report_id": row.get("report_id"),
                "report_reference": row.get("reference"),
                "idempotency_key": key, "created_at": now,
            })
        except sqlite3.IntegrityError:
            existing = await db.fetchone(
                "SELECT * FROM admin_message_batches WHERE idempotency_key=?", (key,),
            )
            await _screen(q, "\n".join([
                design.category(design.GLYPH["done"], "Report Broadcast Already Processed"), "",
                design.field("Broadcast reference", (existing or {}).get("broadcast_id") or "-"),
                design.note("This confirmation was already processed. No duplicate was sent."),
            ]), msg_nav([[InlineKeyboardButton((_emoji_get('ui.message_history_fb62b5', '📜') + " Message History"), callback_data="admin:msg:batches")]]))
            return
        bot = getattr(context, "bot", None) if context is not None else None
        delivered = failed = 0
        final_caption = (
            caption + ("\n\n" + _emoji_get('ui.deizzen_hostintel_powered_deizzen_001_248c01', '⚡') + " DEIZZEN HOSTINTEL · POWERED BY DEIZZEN 001")
        )[:1024]
        for recipient in ids:
            delivery = await record_delivery(
                tg_id, recipient, message_text=caption,
                document_name=filename, document_type="REPORT",
                scan_reference=row.get("reference"), attempts=1,
            )
            delivery_id = delivery["delivery_id"]
            await db.update("admin_messages", {
                "broadcast_id": broadcast_id, "report_id": row.get("report_id"),
                "message_type": "REPORT",
            }, "delivery_id=?", (delivery_id,))
            if bot is None or not callable(getattr(bot, "send_document", None)):
                await update_delivery(delivery_id, "FAILED", error="Telegram bot is not available.")
                failed += 1
                continue
            try:
                sent = await bot.send_document(
                    chat_id=recipient, document=doc, filename=filename,
                    caption=final_caption,
                )
                await update_delivery(
                    delivery_id, "DELIVERED",
                    telegram_message_id=getattr(sent, "message_id", None),
                )
                try:
                    from notifications.centre import SYSTEM, add
                    await add(recipient, SYSTEM, "admin_message",
                              subject="Stored report from the administrator",
                              detail=caption[:240],
                              dedupe_key="admin_message:%s" % delivery_id)
                except Exception as e:
                    logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
                delivered += 1
            except Exception as exc:
                await update_delivery(delivery_id, "FAILED", error=str(exc)[:400])
                failed += 1
        await db.update("admin_message_batches", {
            "delivered": delivered, "failed": failed, "pending": 0,
            "finished_at": now_iso(),
        }, "broadcast_id=?", (broadcast_id,))
        await log_audit(tg_id, "report_broadcast", "broadcast", broadcast_id,
                        "report=%s intended=%d excluded=%d delivered=%d failed=%d" % (
                            row.get("report_id"), len(ids), excluded, delivered, failed))
    lines = [
        design.admin_signature("Report Broadcast Complete")[0], design.ADMIN_RULE,
        design.display("REPORT BROADCAST RESULT"), "",
        design.field("Broadcast reference", broadcast_id),
        design.field("Report reference", row.get("report_id")),
        design.field("Report type", rtype or row.get("report_type")),
        design.field("File name", filename),
        design.field("Target", label),
        design.field("Intended recipients", len(ids)),
        design.field("Excluded recipients", excluded),
        design.field("Delivered", delivered),
        design.field("Failed", failed),
        "",
        design.note("DELIVERED means Telegram accepted the report file. Inspect failed deliveries in Message History."),
    ]
    await _screen(q, "\n".join(lines), msg_nav([
        [InlineKeyboardButton((_emoji_get('ui.broadcast_detail_622719', '📨') + " Broadcast Detail"), callback_data="admin:msg:batch:%s" % broadcast_id)],
        [InlineKeyboardButton((_emoji_get('status.failed', '⚠️') + " Failed Deliveries"), callback_data="admin:msg:history:failed")],
    ], "admin:message"))


async def handle_text(update, context, text):
    data = getattr(context, "user_data", None) or {}
    mode = data.get("admin_msg_mode")
    if not mode:
        return False
    tg_id = update.effective_user.id
    if not await _permitted(tg_id):
        data.pop("admin_msg_mode", None)
        await update.message.reply_text((_emoji_get('security.denied', '⛔') + " Message permission required."))
        return True
    data.pop("admin_msg_mode", None)
    q = type("MsgTextQuery", (), {
        "from_user": update.effective_user,
        "message": update.effective_message,
        "data": "",
    })()
    if mode == "select_search":
        await select_search_results(q, tg_id, text.strip())
        return True
    if mode == "broadcast":
        await preview_broadcast(q, context, tg_id, text.strip())
        return True
    if mode == "template_add":
        try:
            tid = await save_template(tg_id, text.strip())
        except ValueError as e:
            await update.message.reply_text((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️') + " ") + str(e))
            await template_add_prompt(q)
            return True
        await update.message.reply_text((_emoji_get('ui.template_saved_b2dc0f', '✅') + " Template saved: %s") % tid)
        await templates_screen(q, tg_id)
        return True
    if mode == "report_user":
        raw = text.strip()
        if not raw.lstrip("-").isdigit():
            await update.message.reply_text((_emoji_get('ui.send_numeric_telegram_id_a6d83d', '⚠️') + " Send a numeric Telegram ID."))
            data["admin_msg_mode"] = "report_user"
            return True
        await preview_broadcast_report(q, context, tg_id, "user:%s" % raw)
        return True
    return False
