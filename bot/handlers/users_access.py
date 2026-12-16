"""Admin Features 02 — Users & Access.

Complete user lifecycle management: pending, approved, rejected, blocked and
suspended users, administrator roles and permissions, search, selection and
confirmed bulk approval/rejection, and account activity.
"""
import logging
from datetime import datetime, timedelta, timezone

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.ui.emoji import get as _emoji_get
from bot.keyboards.admin_kb import (
    back_to_features, back_to_admin_menu, feature_section_menu, submenu_kb,
)
from bot.keyboards.user_kb import (
    back_text, back_submenu_text, back_section_text, dashboard_text,
)
from bot.ui import design
from bot.ui.formatting import render
from config.settings import Config
from database.db import get_db, now_iso
from notifications.centre import add as add_notification, total_unread
from notifications.notification_queue import enqueue_notification
from security.audit import log_audit
from security.auth import (
    ALL_PERMS, PERM_ADMIN_MGMT, PERM_BLOCK_SUSPEND, PERM_REQUEST_APPROVAL,
    PERM_USER_MGMT, appoint_admin, assign_admin_role, extend_suspension,
    get_user, get_user_state,
    has_permission, is_admin, is_primary_owner, log_user_activity, remove_admin,
    set_user_state, update_admin_permissions,
)

logger = logging.getLogger(__name__)

STATUS_LABELS = {
    "PENDING": "Pending Requests",
    "APPROVED": "Approved Users",
    "REJECTED": "Rejected Users",
    "BLOCKED": "Blocked Users",
    "SUSPENDED": "Suspended Users",
    "ALL": "All Registered Users",
}
ACTION_LABELS = {
    "approve": "Approve",
    "reject": "Reject",
    "block": "Block",
    "suspend": "Suspend",
    "unblock": "Unblock",
    "unsuspend": "End Suspension",
    "pending": "Restore to Pending Review",
}


async def _screen(q, text, markup=None):
    from bot.handlers.callbacks import replace_screen
    await replace_screen(q, render(text), markup=markup)


def _sel(context, tg_id):
    if context is not None and getattr(context, "user_data", None) is not None:
        state = context.user_data.setdefault("ua_selection", {})
        return state
    return _FALLBACK_SEL.setdefault(str(tg_id), {})


_FALLBACK_SEL = {}


def _row_label(row):
    username = str(row.get("username") or "").strip().lstrip("@")
    name = str(row.get("display_name") or "").strip()
    parts = []
    if username:
        parts.append("@" + username)
    if name:
        parts.append(name[:26])
    return " · ".join(parts) or "ID %s" % row.get("telegram_id")


async def dashboard(q, tg_id):
    from bot.ui.emoji import get as emoji_get
    db = await get_db()
    counts = {}
    for status in ("PENDING", "APPROVED", "REJECTED", "BLOCKED", "SUSPENDED"):
        row = await db.fetchone("SELECT COUNT(*) c FROM users WHERE state=?", (status,))
        counts[status] = int((row or {}).get("c") or 0)
    total = int((await db.fetchone("SELECT COUNT(*) c FROM users") or {}).get("c") or 0)
    admins = int((await db.fetchone(
        "SELECT COUNT(*) c FROM administrators WHERE active=1"
    ) or {}).get("c") or 0)
    lines = [
        design.admin_signature("Users & Access")[0], design.ADMIN_RULE,
        design.display("USERS & ACCESS"), "",
        design.field("Total registered users", total),
        design.field("Pending requests", counts["PENDING"]),
        design.field("Approved users", counts["APPROVED"]),
        design.field("Rejected users", counts["REJECTED"]),
        design.field("Blocked users", counts["BLOCKED"]),
        design.field("Suspended users", counts["SUSPENDED"]),
        design.field("Active administrators", admins),
        "",
        design.note("Manage identities, access status, roles and permissions."),
    ]
    markup = feature_section_menu("users", [
        ("%s Pending Requests" % emoji_get("users.pending", "🕒"), "admin:ua:pending"),
        ("%s Approved Users" % emoji_get("users.approved", "✅"), "admin:ua:list:APPROVED:1"),
        ("%s Rejected Users" % emoji_get("users.rejected", "❌"), "admin:ua:list:REJECTED:1"),
        ("%s Blocked Users" % emoji_get("users.blocked", "🚫"), "admin:ua:list:BLOCKED:1"),
        ("%s Suspended Users" % emoji_get("users.suspended", "⏸️"), "admin:ua:list:SUSPENDED:1"),
        ("%s Administrators" % emoji_get("users.administrators", "👑"), "admin:ua:admins"),
        ("%s All Registered Users" % emoji_get("users.all", "👥"), "admin:ua:list:ALL:1"),
        ("%s User Search" % emoji_get("users.search", "🔍"), "admin:ua:search"),
        ("%s Access & Permissions" % emoji_get("users.permissions", "🔐"), "admin:ua:perms"),
        ("%s User Activity" % emoji_get("users.activity", "📜"), "admin:ua:activity"),
    ])
    await _screen(q, "\n".join(lines), markup)


async def _list_users(status, page=1, per_page=8, query=None):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    params = []
    where = []
    if status and status != "ALL":
        where.append("state=?")
        params.append(status)
    if query:
        like = "%" + str(query).strip().lstrip("@") + "%"
        where.append("(CAST(telegram_id AS TEXT) LIKE ? OR username LIKE ? OR display_name LIKE ?)")
        params += [like, like, like]
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = int((await db.fetchone(
        "SELECT COUNT(*) c FROM users" + clause, tuple(params),
    ) or {}).get("c") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT * FROM users" + clause + " ORDER BY id DESC LIMIT ? OFFSET ?",
        tuple(params) + (per_page, (page - 1) * per_page),
    )
    return rows, page, pages, total


def _selection_key(status, query=None):
    return "%s|%s" % (status or "ALL", query or "")


async def show_user_list(q, tg_id, status="PENDING", page=1, query=None,
                         context=None):
    status = str(status or "PENDING").upper()
    rows, page, pages, total = await _list_users(status, page, query=query)
    sel = _sel(context, tg_id)
    active = sel.get("ids") if sel.get("scope") == _selection_key(status, query) else set()
    active = active or set()
    lines = [
        design.admin_signature(STATUS_LABELS.get(status, "Users"))[0],
        design.ADMIN_RULE,
        design.display(STATUS_LABELS.get(status, "USERS & ACCESS")), "",
        design.field("Records", "%d · page %d/%d" % (total, page, pages)),
        design.field("Filter", status),
    ]
    if query:
        lines.append(design.field("Search", query))
    lines.append(design.field("Selected", len(active)))
    if active:
        lines.append(design.note(
            "Selection scope: %s" % ("all records matching the active filter"
                                     if sel.get("mode") == "all" else "current page")
        ))
    lines.append("")
    keyboard = []
    for row in rows:
        glyph, _ = design.status_word(row.get("state"))
        ticks = "☑️" if row["telegram_id"] in active else "⬜"
        lines.append(design.bullet("%s %s · %s · %s · registered %s" % (
            glyph, row["telegram_id"], _row_label(row), row.get("state"),
            str(row.get("created_at") or "")[:16],
        )))
        keyboard.append([
            InlineKeyboardButton(
                "%s Profile · %s" % (ticks, row["telegram_id"]),
                callback_data="admin:ua:user:%s" % row["telegram_id"],
            ),
            InlineKeyboardButton(
                "☑️ Select" if row["telegram_id"] not in active else "⬜ Unselect",
                callback_data="admin:ua:select:%s:%s:%d" % (row["telegram_id"], status, page),
            ),
        ])
    if not rows:
        lines.append(design.note("No user records match this view."))
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(
            ("%s Prev" % _emoji_get("navigation.previous", "⬅️")), callback_data="admin:ua:list:%s:%d" % (status, page - 1),
        ))
    if page < pages:
        nav.append(InlineKeyboardButton(
            ("%s Next" % _emoji_get("navigation.next", "➡️")), callback_data="admin:ua:list:%s:%d" % (status, page + 1),
        ))
    if nav:
        keyboard.append(nav)
    # Selection controls clearly distinguish current page from all matching.
    keyboard.append([
        InlineKeyboardButton(
            "☑️ Select Current Page",
            callback_data="admin:ua:selectpage:%s:%d" % (status, page),
        ),
        InlineKeyboardButton(
            "☑️ Select All Matching (%d)" % total,
            callback_data="admin:ua:selectall:%s" % status,
        ),
    ])
    if active:
        keyboard.append([
            InlineKeyboardButton(("%s Clear Selection" % _emoji_get("navigation.cancel", "❌")), callback_data="admin:ua:clear"),
            InlineKeyboardButton(
                "✅ Approve Selected (%d)" % len(active),
                callback_data="admin:ua:bulk:approve",
            ),
        ])
        keyboard.append([InlineKeyboardButton(
            "❌ Reject Selected (%d)" % len(active),
            callback_data="admin:ua:bulk:reject",
        )])
    keyboard.append([
        InlineKeyboardButton("🕒 Pending", callback_data="admin:ua:pending"),
        InlineKeyboardButton("👥 All Users", callback_data="admin:ua:list:ALL:1"),
        InlineKeyboardButton("🔍 Search", callback_data="admin:ua:search"),
    ])
    markup = submenu_kb("admin:sec:users", keyboard)
    await _screen(q, "\n".join(lines), markup)


async def show_pending(q, tg_id, page=1, context=None):
    await show_user_list(q, tg_id, "PENDING", page, context=context)


async def show_user_profile(q, tg_id, target_id, context=None):
    db = await get_db()
    user = await db.fetchone("SELECT * FROM users WHERE telegram_id=?", (target_id,))
    if not user:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "User Not Found"), "",
            design.warning("No registered account with that Telegram ID."),
        ]), back_to_admin_menu())
        return
    history = await db.fetchall(
        "SELECT * FROM account_status_history WHERE user_telegram_id=? ORDER BY id DESC LIMIT 15",
        (target_id,),
    )
    scans = int((await db.fetchone(
        "SELECT COUNT(*) c FROM scan_jobs WHERE user_telegram_id=?", (target_id,),
    ) or {}).get("c") or 0)
    images = int((await db.fetchone(
        "SELECT COUNT(*) c FROM image_scans WHERE user_telegram_id=?", (target_id,),
    ) or {}).get("c") or 0)
    reports = int((await db.fetchone(
        "SELECT COUNT(*) c FROM scan_jobs WHERE user_telegram_id=? "
        "AND status IN ('COMPLETED','PARTIAL')", (target_id,),
    ) or {}).get("c") or 0)
    notifs = int((await db.fetchone(
        "SELECT COUNT(*) c FROM notifications WHERE owner_telegram_id=?", (target_id,),
    ) or {}).get("c") or 0)
    messages = int((await db.fetchone(
        "SELECT COUNT(*) c FROM admin_messages WHERE recipient_telegram_id=?", (target_id,),
    ) or {}).get("c") or 0)
    invoices = int((await db.fetchone(
        "SELECT COUNT(*) c FROM invoices WHERE customer_telegram_id=?", (target_id,),
    ) or {}).get("c") or 0)
    admin_row = await db.fetchone(
        "SELECT * FROM administrators WHERE telegram_id=?", (target_id,),
    )
    state = str(user.get("state") or "").upper()
    suspended_since = next((
        str(item.get("created_at") or "")[:19] for item in history
        if str(item.get("new_state") or "").upper() == "SUSPENDED"
    ), None)
    lines = [
        design.admin_signature("User Profile")[0], design.ADMIN_RULE,
        design.display("USER PROFILE"), "",
        design.field("Telegram ID", user.get("telegram_id")),
        design.field("Username", "@" + str(user["username"]).lstrip("@")
                     if user.get("username") else "-"),
        design.field("Display name", user.get("display_name") or "-"),
        design.field("Account status", user.get("state")),
        design.field("Role", (admin_row or {}).get("role") or (
            "primary_owner" if (admin_row or {}).get("is_primary_owner")
            else "backup_owner" if (admin_row or {}).get("is_backup_owner")
            else "delegated" if admin_row and admin_row.get("active") else "user"
        )),
        design.field("Registered", str(user.get("created_at") or "-")[:19]),
        design.field("Approved at", str(user.get("approved_at") or "-")[:19]),
        design.field("Approving administrator", user.get("approved_by") or "-"),
        "",
        design.category("📊", "Activity Summary"),
        design.field("Scans", scans),
        design.field("Image scans", images),
        design.field("Reports", reports),
        design.field("Notifications", notifs),
        design.field("Admin messages", messages),
        design.field("Invoices", invoices),
        "",
    ]
    if user.get("rejected_reason"):
        lines.append(design.field("Rejection reason", user.get("rejected_reason")))
    if user.get("blocked_reason"):
        lines.append(design.field("Blocking reason", user.get("blocked_reason")))
    if user.get("suspended_reason"):
        lines.append(design.field("Suspension reason", user.get("suspended_reason")))
    if state == "SUSPENDED" or user.get("suspended_until"):
        lines.append(design.field("Suspension start", suspended_since or "-"))
        lines.append(design.field(
            "Suspension expiry",
            str(user.get("suspended_until"))[:19] if user.get("suspended_until")
            else "INDEFINITE",
        ))
    lines.append(design.category("🗂️", "Status History"))
    if history:
        for item in history:
            lines.append(design.bullet("%s · %s → %s · actor %s%s" % (
                str(item.get("created_at") or "")[:19],
                item.get("previous_state") or "-", item.get("new_state"),
                item.get("actor_telegram_id") or "-",
                (" · " + str(item.get("reason"))) if item.get("reason") else "",
            )))
    else:
        lines.append(design.note("No status changes recorded yet."))

    rows = []
    if state == "PENDING":
        rows.append([
            InlineKeyboardButton(("%s Approve" % _emoji_get("status.approved", "✅")), callback_data="admin:ua:act:approve:%s" % target_id),
            InlineKeyboardButton(("%s Reject" % _emoji_get("status.rejected", "❌")), callback_data="admin:ua:act:reject:%s" % target_id),
        ])
        rows.append([InlineKeyboardButton(
            "❌ Reject with Reason",
            callback_data="admin:ua:act:reject_reason:%s" % target_id,
        )])
    if state == "APPROVED":
        rows.append([
            InlineKeyboardButton(("%s Suspend" % _emoji_get("status.suspended", "⏸️")), callback_data="admin:ua:act:suspend_reason:%s" % target_id),
            InlineKeyboardButton(("%s Block" % _emoji_get("status.blocked", "🚫")), callback_data="admin:ua:act:block_reason:%s" % target_id),
        ])
    if state == "REJECTED":
        rows.append([
            InlineKeyboardButton("🕒 Restore to Pending", callback_data="admin:ua:act:pending:%s" % target_id),
            InlineKeyboardButton("✅ Reconsider & Approve", callback_data="admin:ua:act:approve:%s" % target_id),
        ])
    if state == "BLOCKED":
        rows.append([InlineKeyboardButton("🔓 Unblock", callback_data="admin:ua:act:unblock:%s" % target_id)])
    if state == "SUSPENDED":
        rows.append([
            InlineKeyboardButton("📅 Extend Suspension", callback_data="admin:ua:act:extend_suspension:%s" % target_id),
            InlineKeyboardButton("▶️ End Suspension", callback_data="admin:ua:act:unsuspend:%s" % target_id),
        ])
    rows.append([
        InlineKeyboardButton("✉️ Message User", callback_data="admin:msg:user:%s" % target_id),
        InlineKeyboardButton("🗂️ Activity", callback_data="admin:ua:activity:%s" % target_id),
    ])
    rows.append([InlineKeyboardButton(
        "↩️ Back to %s" % STATUS_LABELS.get(state, "Pending Requests"),
        callback_data="admin:ua:pending" if state == "PENDING" else "admin:ua:list:%s:1" % state,
    )])
    markup = submenu_kb("admin:sec:users", rows)
    await _screen(q, "\n".join(lines), markup)


async def show_search_prompt(q):
    lines = [
        design.admin_signature("User Search")[0], design.ADMIN_RULE,
        design.display("USER SEARCH"), "",
        design.note("Send a name, Telegram username, Telegram ID, registration reference or account status."),
        design.note("Send /cancel to stop."),
    ]
    markup = submenu_kb("admin:sec:users", [[
        InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", "❌")), callback_data="admin:ua:pending"),
    ]])
    await _screen(q, "\n".join(lines), markup)


async def show_search_results(q, tg_id, query, page=1, context=None):
    rows, page, pages, total = await _list_users("ALL", page, query=query)
    lines = [
        design.admin_signature("User Search")[0], design.ADMIN_RULE,
        design.display("USER SEARCH"), "",
        design.field("Search", query or "all users"),
        design.field("Matches", total),
        design.field("Page", "%d/%d" % (page, pages)), "",
    ]
    kb = []
    for row in rows:
        glyph, _ = design.status_word(row.get("state"))
        lines.append(design.bullet("%s %s · %s · %s" % (
            glyph, row["telegram_id"], _row_label(row), row.get("state"),
        )))
        kb.append([InlineKeyboardButton(
            "👤 %s · %s" % (_row_label(row)[:26], row["telegram_id"]),
            callback_data="admin:ua:user:%s" % row["telegram_id"],
        )])
    if not rows:
        lines.append(design.note("No user matches that search."))
    if pages > 1:
        nav = []
        if page > 1:
            nav.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", "⬅️")), callback_data="admin:ua:searchpage:%d" % (page - 1)))
        if page < pages:
            nav.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", "➡️")), callback_data="admin:ua:searchpage:%d" % (page + 1)))
        kb.append(nav)
    kb.append([
        InlineKeyboardButton("🔍 Search Again", callback_data="admin:ua:search"),
        InlineKeyboardButton("👥 All Users", callback_data="admin:ua:list:ALL:1"),
    ])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:users", kb))


async def _notify(target, subject, detail, key):
    try:
        await add_notification(target, "USER_REQUESTS", "request_answered",
                               subject=subject, detail=detail, dedupe_key=key)
    except Exception as e:
        logger.debug("user notification skipped: %s", e)
    try:
        await enqueue_notification(
            target, "ACCESS_UPDATE",
            {"text": "%s\n%s" % (subject, detail), "target": str(target)},
            notification_id=key,
        )
    except Exception as e:
        logger.debug("queue skipped: %s", e)


def _state_for_action(action):
    return {
        "approve": "APPROVED",
        "reject": "REJECTED",
        "block": "BLOCKED",
        "suspend": "SUSPENDED",
        "unblock": "APPROVED",
        "unsuspend": "APPROVED",
        "pending": "PENDING",
    }.get(action)


async def apply_action(target_id, action, actor_id, reason=None):
    """Server-side single user action.  Returns (ok, message)."""
    state = _state_for_action(action)
    if not state:
        return False, "Unknown action."
    if target_id == Config.PRIMARY_OWNER_ID:
        return False, "The primary owner account is protected."
    user = await get_user(target_id)
    if not user:
        return False, "User not found."
    current = str(user.get("state") or "").upper()
    if action == "approve" and current not in ("PENDING", "REJECTED"):
        return False, "This account is not pending or rejected (state: %s)." % current
    if action in ("reject",) and current not in ("PENDING",):
        return False, "Only a pending request can be rejected."
    if action in ("unblock",) and current != "BLOCKED":
        return False, "This account is not blocked."
    if action in ("unsuspend",) and current != "SUSPENDED":
        return False, "This account is not suspended."
    if action == "block" and current == "BLOCKED":
        return False, "This account is already blocked."
    if action == "suspend" and current == "SUSPENDED":
        return False, "This account is already suspended."
    reason = reason or {
        "approve": "approved by administrator",
        "reject": "rejected by administrator",
        "block": "blocked by administrator",
        "suspend": "suspended by administrator",
        "unblock": "unblocked by administrator",
        "unsuspend": "suspension ended by administrator",
        "pending": "restored to pending review",
    }.get(action, action)
    await set_user_state(target_id, state, actor_id=actor_id, reason=reason)
    subject = {
        "APPROVED": "Access approved",
        "REJECTED": "Access rejected",
        "BLOCKED": "Access blocked",
        "SUSPENDED": "Access suspended",
        "PENDING": "Access restored to pending review",
    }.get(state, "Account updated")
    detail = reason if action in ("reject", "block", "suspend") else (
        "Use /start to open the dashboard." if state == "APPROVED" else
        "Your access status was updated."
    )
    await _notify(target_id, subject, detail, "ua:%s:%s:%s" % (target_id, state, now_iso()[:10]))
    return True, "OK"


async def perform_individual(q, tg_id, action, target_id):
    if action in ("approve", "reject"):
        permitted = (await has_permission(tg_id, PERM_REQUEST_APPROVAL)
                     or await has_permission(tg_id, PERM_USER_MGMT))
    elif action in ("block", "suspend", "unblock", "unsuspend"):
        permitted = (await has_permission(tg_id, PERM_BLOCK_SUSPEND)
                     or await has_permission(tg_id, PERM_USER_MGMT))
    else:
        permitted = await has_permission(tg_id, PERM_USER_MGMT)
    if not permitted:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
            design.warning("This account lacks the required permission."),
        ]), back_to_admin_menu())
        return
    ok, msg = await apply_action(target_id, action, tg_id)
    await log_audit(tg_id, "user_action_%s" % action, "user", target_id,
                    "OK" if ok else msg, severity="INFO" if ok else "WARNING")
    lines = [
        design.category(
            design.GLYPH["done"] if ok else design.GLYPH["warning"],
            "User Updated" if ok else "Action Not Applied",
        ), "",
        design.field("Telegram ID", target_id),
        design.field("Action", ACTION_LABELS.get(action, action)),
        msg if not ok else design.note("The account status was saved and the user was notified."),
    ]
    await _screen(q, "\n".join(lines), InlineKeyboardMarkup([
        [InlineKeyboardButton(("%s View Profile" % _emoji_get("user.account", "👤")), callback_data="admin:ua:user:%s" % target_id)],
        [InlineKeyboardButton("🕒 Pending Requests", callback_data="admin:ua:pending")],
        *[list(r) for r in back_to_features("admin:sec:users").inline_keyboard],
    ]))


async def toggle_selection(q, tg_id, target_id, status, page, context=None):
    sel = _sel(context, tg_id)
    scope = _selection_key(status)
    if sel.get("scope") != scope:
        sel.clear()
        sel["scope"] = scope
        sel["ids"] = set()
        sel["mode"] = "page"
    ids = sel.setdefault("ids", set())
    if target_id in ids:
        ids.discard(target_id)
    else:
        ids.add(target_id)
    await show_user_list(q, tg_id, status, page, context=context)


async def select_page(q, tg_id, status, page, context=None):
    rows, page, pages, total = await _list_users(status, page)
    sel = _sel(context, tg_id)
    sel.clear()
    sel["scope"] = _selection_key(status)
    sel["ids"] = {r["telegram_id"] for r in rows}
    sel["mode"] = "page"
    sel["page"] = page
    await show_user_list(q, tg_id, status, page, context=context)


async def select_all_matching(q, tg_id, status, context=None):
    db = await get_db()
    params = []
    where = ""
    if status and status != "ALL":
        where = " WHERE state=?"
        params.append(status)
    rows = await db.fetchall(
        "SELECT telegram_id FROM users" + where, tuple(params),
    )
    sel = _sel(context, tg_id)
    sel.clear()
    sel["scope"] = _selection_key(status)
    sel["ids"] = {r["telegram_id"] for r in rows}
    sel["mode"] = "all"
    lines = [
        design.admin_signature("Selection Updated")[0], design.ADMIN_RULE,
        design.display("SELECT ALL MATCHING"), "",
        design.field("Filter", status),
        design.field("Selected records", len(rows)),
        design.note("This selected every record that matches the active filter, not only the current page."),
    ]
    await _screen(q, "\n".join(lines), InlineKeyboardMarkup([
        [InlineKeyboardButton("✅ Approve Selected", callback_data="admin:ua:bulk:approve")],
        [InlineKeyboardButton("❌ Reject Selected", callback_data="admin:ua:bulk:reject")],
        [InlineKeyboardButton(("%s Clear Selection" % _emoji_get("navigation.cancel", "❌")), callback_data="admin:ua:clear")],
        [InlineKeyboardButton("👥 View Records", callback_data="admin:ua:list:%s:1" % status)],
        *[list(r) for r in back_to_features("admin:sec:users").inline_keyboard],
    ]))


async def clear_selection(q, tg_id, context=None):
    sel = _sel(context, tg_id)
    scope = sel.get("scope") or "PENDING|"
    sel.clear()
    status = scope.split("|", 1)[0]
    await show_user_list(q, tg_id, status, 1, context=context)


async def bulk_confirm(q, tg_id, decision, context=None):
    sel = _sel(context, tg_id)
    ids = sorted(sel.get("ids") or set())
    if not ids:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["warning"], "No Selection"), "",
            design.warning("Select at least one user first."),
        ]), back_to_features("admin:sec:users"))
        return
    # Count eligible affected records.
    db = await get_db()
    eligible = []
    for target in ids:
        row = await db.fetchone("SELECT state, telegram_id FROM users WHERE telegram_id=?", (target,))
        if not row or target == Config.PRIMARY_OWNER_ID:
            continue
        state = str(row.get("state") or "").upper()
        if decision == "approve" and state in ("PENDING", "REJECTED"):
            eligible.append(target)
        elif decision == "reject" and state == "PENDING":
            eligible.append(target)
    lines = [
        design.admin_signature("Confirm Bulk Action")[0], design.ADMIN_RULE,
        design.display("CONFIRM BULK %s" % decision.upper()), "",
        design.field("Selected records", len(ids)),
        design.field("Affected records", len(eligible)),
        design.field("Excluded", len(ids) - len(eligible)),
        design.note("Excluded records are not in an applicable state or are the protected primary owner."),
        "",
        design.warning("This will change %d account(s). Confirm to continue." % len(eligible)),
    ]
    await _screen(q, "\n".join(lines), InlineKeyboardMarkup([
        [InlineKeyboardButton(
            "✅ Confirm %s %d" % (ACTION_LABELS.get(decision, decision), len(eligible)),
            callback_data="admin:ua:bulk:confirm:%s" % decision,
        )],
        [InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", "❌")), callback_data="admin:ua:bulk:cancel")],
    ]))


async def bulk_execute(q, tg_id, decision, context=None):
    if decision in ("approve", "reject"):
        permitted = (await has_permission(tg_id, PERM_REQUEST_APPROVAL)
                     or await has_permission(tg_id, PERM_USER_MGMT))
    else:
        permitted = await has_permission(tg_id, PERM_USER_MGMT)
    if not permitted:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
            design.warning("This account lacks the required permission."),
        ]), back_to_admin_menu())
        return
    sel = _sel(context, tg_id)
    ids = sorted(sel.get("ids") or set())
    ok_count = 0
    failures = []
    for target in ids:
        ok, msg = await apply_action(target, decision, tg_id)
        if ok:
            ok_count += 1
        elif msg not in ("User not found.",):
            failures.append("%s: %s" % (target, msg))
    await log_audit(tg_id, "bulk_user_%s" % decision, "user", "selection",
                    "affected=%d selected=%d" % (ok_count, len(ids)), severity="INFO")
    sel.clear()
    lines = [
        design.category(design.GLYPH["done"], "Bulk Action Complete"), "",
        design.field("Action", ACTION_LABELS.get(decision, decision)),
        design.field("Records affected", ok_count),
        design.field("Selected records", len(ids)),
        design.field("Excluded", len(ids) - ok_count),
    ]
    if failures:
        lines += ["", design.category("⚠️", "Exclusions")]
        lines += [design.bullet(item) for item in failures[:12]]
    await _screen(q, "\n".join(lines), InlineKeyboardMarkup([
        [InlineKeyboardButton("🕒 Pending Requests", callback_data="admin:ua:pending")],
        [InlineKeyboardButton("👥 Users & Access", callback_data="admin:sec:users")],
        *[list(r) for r in back_to_features("admin:sec:users").inline_keyboard],
    ]))


async def show_admins(q, tg_id):
    db = await get_db()
    rows = await db.fetchall(
        "SELECT a.*, u.username, u.display_name FROM administrators a "
        "LEFT JOIN users u ON u.telegram_id=a.telegram_id ORDER BY a.id"
    )
    lines = [
        design.admin_signature("Administrators")[0], design.ADMIN_RULE,
        design.display("ADMINISTRATORS"), "",
        design.note("Primary owner access is protected. Only the primary owner may change administrators."),
        "",
    ]
    kb = []
    for row in rows:
        role = row.get("role") or (
            "primary_owner" if row.get("is_primary_owner")
            else "backup_owner" if row.get("is_backup_owner")
            else "delegated"
        )
        active = bool(row.get("active"))
        lines.append(design.bullet("%s %s · @%s · role %s · %s · assigned %s" % (
            design.GLYPH["ok"] if active else design.GLYPH["bad"],
            row.get("telegram_id"), row.get("username") or "-",
            role, "ACTIVE" if active else "REMOVED",
            str(row.get("appointed_at") or "-")[:16],
        )))
        perms = row.get("permissions") or "-"
        lines.append(design.note("  permissions: " + perms[:160]))
        if not row.get("is_primary_owner"):
            kb.append([
                InlineKeyboardButton("👑 Backup Owner", callback_data="admin:ua:admins:role:%s:backup_owner" % row["telegram_id"]),
                InlineKeyboardButton("👤 Delegated", callback_data="admin:ua:admins:role:%s:delegated" % row["telegram_id"]),
                InlineKeyboardButton("🛑 Revoke", callback_data="admin:ua:admins:revoke:%s" % row["telegram_id"]),
            ])
            if active:
                kb.append([InlineKeyboardButton(
                    "🔐 Change Permissions · %s" % row["telegram_id"],
                    callback_data="admin:ua:admins:perms:%s" % row["telegram_id"],
                )])
    kb.append([InlineKeyboardButton("➕ Add Administrator", callback_data="admin:ua:admins:add")])
    lines += ["", design.note("Commands: /appoint_admin <telegram_id> <permissions> and /remove_admin <telegram_id>.")]
    kb.append([InlineKeyboardButton("📜 Administrator History", callback_data="admin:ua:admins:history")])
    kb.append([InlineKeyboardButton("🔐 Access & Permissions", callback_data="admin:ua:perms")])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:users", kb))


async def change_role(q, tg_id, target_id, role):
    if not is_primary_owner(tg_id):
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
            design.warning("Only the primary owner can change administrator roles."),
        ]), back_to_admin_menu())
        return
    ok, msg = await assign_admin_role(target_id, role, tg_id)
    await _screen(q, "\n".join([
        design.category(design.GLYPH["done"] if ok else design.GLYPH["warning"],
                        "Role Updated" if ok else "Role Not Changed"), "",
        design.field("Administrator", target_id),
        design.field("Role", role),
        msg if not ok else design.note("The administrator role change was audited."),
    ]), InlineKeyboardMarkup([
        [InlineKeyboardButton("👑 Administrators", callback_data="admin:ua:admins")],
        *[list(r) for r in back_to_features("admin:sec:users").inline_keyboard],
    ]))


async def revoke_admin(q, tg_id, target_id):
    if not is_primary_owner(tg_id):
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
            design.warning("Only the primary owner can revoke administrator access."),
        ]), back_to_admin_menu())
        return
    ok, msg = await remove_admin(target_id, tg_id)
    await _screen(q, "\n".join([
        design.category(design.GLYPH["done"] if ok else design.GLYPH["warning"],
                        "Administrator Revoked" if ok else "Administrator Not Revoked"), "",
        design.field("Telegram ID", target_id),
        msg if not ok else design.note("The revocation was audited. The primary owner cannot be removed."),
    ]), InlineKeyboardMarkup([
        [InlineKeyboardButton("👑 Administrators", callback_data="admin:ua:admins")],
        *[list(r) for r in back_to_features("admin:sec:users").inline_keyboard],
    ]))


async def show_permissions(q, tg_id):
    db = await get_db()
    admins = await db.fetchall("SELECT telegram_id, permissions, role FROM administrators WHERE active=1")
    lines = [
        design.admin_signature("Access & Permissions")[0], design.ADMIN_RULE,
        design.display("ACCESS & PERMISSIONS"), "",
        design.note("Permissions are enforced on the server for every privileged action."),
        "",
        design.category("🔐", "Permissions"),
    ]
    from security.auth import PERMISSION_LABELS
    for perm in ALL_PERMS:
        lines.append(design.bullet("%s — %s" % (perm, PERMISSION_LABELS.get(perm, perm))))
    lines += ["", design.category("👑", "Active Administrators")]
    for row in admins:
        lines.append(design.bullet("%s · %s · %s" % (
            row.get("telegram_id"), row.get("role") or "administrator",
            row.get("permissions") or "all (primary owner)",
        )))
    await _screen(q, "\n".join(lines), feature_section_menu("users", [
        ("👑 Administrators", "admin:ua:admins"),
        ("📜 User Activity", "admin:ua:activity"),
    ]))


async def show_activity(q, tg_id, target_id=None):
    db = await get_db()
    params = []
    where = ""
    if target_id:
        where = " WHERE user_telegram_id=?"
        params.append(target_id)
    rows = await db.fetchall(
        "SELECT * FROM user_activity" + where + " ORDER BY id DESC LIMIT 40",
        tuple(params),
    )
    lines = [
        design.admin_signature("User Activity")[0], design.ADMIN_RULE,
        design.display("USER ACTIVITY"), "",
        design.field("User filter", target_id or "all users"), "",
    ]
    if not rows:
        lines.append(design.note("No account activity recorded yet."))
    for row in rows:
        lines.append(design.bullet("%s · user %s · %s%s" % (
            str(row.get("created_at") or "")[:19], row.get("user_telegram_id"),
            row.get("activity_type"),
            (" · " + str(row.get("detail"))[:160]) if row.get("detail") else "",
        )))
    await _screen(q, "\n".join(lines), feature_section_menu("users", [
        ("🕒 Pending Requests", "admin:ua:pending"),
        ("👥 All Registered Users", "admin:ua:list:ALL:1"),
    ]))


ACTION_PROMPTS = {
    "reject_reason": ("reject", "Reject with Reason",
                     "Send the rejection reason. It is stored with the administrator identity and time."),
    "block_reason": ("block", "Block with Reason",
                     "Send the reason for blocking this account. The user is notified."),
    "suspend_reason": ("suspend", "Suspend with Reason",
                       "Send the reason for suspending this account. The user is notified."),
    "extend_suspension": ("extend", "Extend Suspension",
                          "Send a number of days (for example 7) or a future end date (YYYY-MM-DD)."),
}


def _parse_extension(text):
    raw = str(text or "").strip()
    now = datetime.now(timezone.utc)
    try:
        days = int(raw)
        if 0 < days <= 3650:
            return (now + timedelta(days=days)).isoformat(timespec="seconds")
    except (TypeError, ValueError):
        pass
    try:
        day = datetime.strptime(raw[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        if day.date() <= now.date():
            return None
        return day.replace(hour=23, minute=59, second=59).isoformat(timespec="seconds")
    except ValueError:
        return None


async def prompt_action(q, context, tg_id, action, target_id):
    spec = ACTION_PROMPTS.get(action)
    if not spec:
        await perform_individual(q, tg_id, action, target_id)
        return
    base_action = spec[0]
    if base_action == "reject":
        permitted = (await has_permission(tg_id, PERM_REQUEST_APPROVAL)
                     or await has_permission(tg_id, PERM_USER_MGMT))
    elif base_action in ("block", "suspend", "extend"):
        permitted = (await has_permission(tg_id, PERM_BLOCK_SUSPEND)
                     or await has_permission(tg_id, PERM_USER_MGMT))
    else:
        permitted = await has_permission(tg_id, PERM_USER_MGMT)
    if not permitted:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
            design.warning("This account lacks the required permission."),
        ]), back_to_admin_menu())
        return
    user = await get_user(target_id)
    if not user:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "User Not Found"), "",
            design.warning("No registered account with that Telegram ID."),
        ]), back_to_admin_menu())
        return
    if context is not None and getattr(context, "user_data", None) is not None:
        context.user_data["admin_ua_mode"] = "%s:%s" % (action, target_id)
    await _screen(q, "\n".join([
        design.admin_signature(spec[1])[0], design.ADMIN_RULE,
        design.display(spec[1].upper()), "",
        design.field("Telegram ID", target_id),
        design.field("Account status", user.get("state") or "-"),
        design.note(spec[2]),
        design.note("Send /cancel to stop."),
    ]), InlineKeyboardMarkup([[InlineKeyboardButton(
        ("%s Cancel" % _emoji_get("navigation.cancel", "❌")), callback_data="admin:ua:user:%s" % target_id,
    )]]))


async def prompt_admin_add(q, context, tg_id):
    if not is_primary_owner(tg_id):
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
            design.warning("Only the primary owner can add administrators."),
        ]), back_to_admin_menu())
        return
    if context is not None and getattr(context, "user_data", None) is not None:
        context.user_data["admin_ua_mode"] = "add_admin"
    await _screen(q, "\n".join([
        design.admin_signature("Add Administrator")[0], design.ADMIN_RULE,
        design.display("ADD ADMINISTRATOR"), "",
        design.field("Format", "telegram_id | permissions | role"),
        design.note("Permissions: all, or a comma-separated list of permission names below."),
        design.note("Role is optional: delegated (default) or backup_owner."),
        design.note("Example: 123456789 | user_management,reports_analytics | delegated"),
        "",
        design.note("Available permissions: " + ", ".join(ALL_PERMS)),
        design.note("Send /cancel to stop."),
    ]), InlineKeyboardMarkup([[InlineKeyboardButton(
        ("%s Cancel" % _emoji_get("navigation.cancel", "❌")), callback_data="admin:ua:admins",
    )]]))


async def prompt_admin_perms(q, context, tg_id, target_id):
    if not is_primary_owner(tg_id):
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
            design.warning("Only the primary owner can change administrator permissions."),
        ]), back_to_admin_menu())
        return
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM administrators WHERE telegram_id=?", (target_id,),
    )
    if not row:
        await show_admins(q, tg_id)
        return
    if context is not None and getattr(context, "user_data", None) is not None:
        context.user_data["admin_ua_mode"] = "admin_perms:%s" % target_id
    await _screen(q, "\n".join([
        design.admin_signature("Change Administrator Permissions")[0], design.ADMIN_RULE,
        design.display("CHANGE ADMINISTRATOR PERMISSIONS"), "",
        design.field("Administrator", target_id),
        design.field("Current permissions", row.get("permissions") or "-"),
        design.note("Send all, or a comma-separated list of permission names below."),
        "",
        design.note("Available permissions: " + ", ".join(ALL_PERMS)),
        design.note("Send /cancel to stop."),
    ]), InlineKeyboardMarkup([[InlineKeyboardButton(
        ("%s Cancel" % _emoji_get("navigation.cancel", "❌")), callback_data="admin:ua:admins",
    )]]))


# Text prompts handled by text_router.
async def handle_text(update, context, text):
    """Handle administrator search, reason, suspension and admin text input."""
    data = getattr(context, "user_data", None) or {}
    mode = data.get("admin_ua_mode")
    tg_id = update.effective_user.id
    if not mode:
        return False
    if not await is_admin(tg_id):
        data.pop("admin_ua_mode", None)
        await update.message.reply_text("⛔ Administrators only.")
        return True
    data.pop("admin_ua_mode", None)
    q = type("TextQuery", (), {
        "from_user": update.effective_user,
        "message": update.effective_message,
        "data": "",
    })()
    if mode == "search":
        data["admin_ua_query"] = text.strip()
        data["admin_ua_page"] = 1
        await show_search_results(q, tg_id, text.strip())
        return True
    if mode == "searchpage":
        page = data.get("admin_ua_page", 1)
        await show_search_results(q, tg_id, data.get("admin_ua_query") or "", page)
        return True
    reason_map = {
        "reject_reason": ("reject", "User Rejected"),
        "block_reason": ("block", "User Blocked"),
        "suspend_reason": ("suspend", "User Suspended"),
    }
    if mode.split(":", 1)[0] in reason_map:
        action_key, raw_id = mode.split(":", 1)
        target = int(raw_id)
        action, title = reason_map[action_key]
        if action == "reject":
            permitted = (await has_permission(tg_id, PERM_REQUEST_APPROVAL)
                         or await has_permission(tg_id, PERM_USER_MGMT))
        else:
            permitted = (await has_permission(tg_id, PERM_BLOCK_SUSPEND)
                         or await has_permission(tg_id, PERM_USER_MGMT))
        if not permitted:
            await update.message.reply_text("⛔ Insufficient permissions.")
            return True
        reason = text.strip()[:500] or "No reason provided."
        ok, msg = await apply_action(target, action, tg_id, reason=reason)
        await log_audit(tg_id, "user_action_%s" % action, "user", target,
                        reason, severity="INFO" if ok else "WARNING")
        await update.message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["done"] if ok else design.GLYPH["warning"],
                                title if ok else "Action Not Applied"), "",
                design.field("Telegram ID", target),
                design.field("Reason", reason) if ok else design.warning(msg),
            ])), parse_mode="HTML",
            reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton(
                ("%s View Profile" % _emoji_get("user.account", "👤")), callback_data="admin:ua:user:%s" % target,
            )]]),
        )
        return True
    if mode.startswith("extend_suspension:"):
        target = int(mode.split(":", 1)[1])
        if not (await has_permission(tg_id, PERM_BLOCK_SUSPEND)
                or await has_permission(tg_id, PERM_USER_MGMT)):
            await update.message.reply_text("⛔ Insufficient permissions.")
            return True
        until = _parse_extension(text)
        if not until:
            data["admin_ua_mode"] = mode
            await update.message.reply_text(
                "⚠️ Send a number of days (for example 7) or a future date as YYYY-MM-DD."
            )
            return True
        ok, msg = await extend_suspension(
            target, until, tg_id, reason="suspension extended to %s" % until[:10],
        )
        await update.message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["done"] if ok else design.GLYPH["warning"],
                                "Suspension Extended" if ok else "Action Not Applied"), "",
                design.field("Telegram ID", target),
                design.field("New expiry", until[:19]) if ok else design.warning(msg),
            ])), parse_mode="HTML",
            reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton(
                ("%s View Profile" % _emoji_get("user.account", "👤")), callback_data="admin:ua:user:%s" % target,
            )]]),
        )
        return True
    if mode == "add_admin":
        if not is_primary_owner(tg_id):
            await update.message.reply_text("⛔ Only the primary owner can add administrators.")
            return True
        parts = [p.strip() for p in text.split("|")]
        try:
            target = int(parts[0])
        except (IndexError, ValueError):
            await update.message.reply_text("⚠️ Send: telegram_id | permissions | role")
            data["admin_ua_mode"] = "add_admin"
            return True
        raw_perms = parts[1].lower() if len(parts) > 1 else ""
        if raw_perms in ("all", "*"):
            perms = list(ALL_PERMS)
        else:
            perms = [p.strip() for p in raw_perms.split(",") if p.strip()]
        role = parts[2].strip().lower() if len(parts) > 2 and parts[2].strip() else None
        if role and role not in ("delegated", "backup_owner"):
            await update.message.reply_text("⚠️ Role must be delegated or backup_owner.")
            data["admin_ua_mode"] = "add_admin"
            return True
        ok, msg = await appoint_admin(target, perms, tg_id, role=role)
        await update.message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["done"] if ok else design.GLYPH["warning"],
                                "Administrator Added" if ok else "Administrator Not Added"), "",
                design.field("Telegram ID", target),
                design.field("Role", role or "delegated"),
                design.field("Permissions", ", ".join(perms) if ok else msg),
            ])), parse_mode="HTML",
            reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton(
                "👑 Administrators", callback_data="admin:ua:admins",
            )]]),
        )
        return True
    if mode.startswith("admin_perms:"):
        if not is_primary_owner(tg_id):
            await update.message.reply_text("⛔ Only the primary owner can change permissions.")
            return True
        target = int(mode.split(":", 1)[1])
        raw_perms = text.strip().lower()
        if raw_perms in ("all", "*"):
            perms = list(ALL_PERMS)
        else:
            perms = [p.strip() for p in raw_perms.split(",") if p.strip()]
        if not perms:
            await update.message.reply_text("⚠️ Send all or a comma-separated list of permissions.")
            data["admin_ua_mode"] = mode
            return True
        ok, msg = await update_admin_permissions(target, perms, tg_id)
        await update.message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["done"] if ok else design.GLYPH["warning"],
                                "Permissions Updated" if ok else "Permissions Not Changed"), "",
                design.field("Administrator", target),
                design.field("Permissions", ", ".join(perms) if ok else msg),
            ])), parse_mode="HTML",
            reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton(
                "👑 Administrators", callback_data="admin:ua:admins",
            )]]),
        )
        return True
    return False
