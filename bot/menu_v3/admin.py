"""Admin screens for menu v3 (section I).

The new admin menu is the front door.  Every existing administrator function
stays reachable: the new screens cover Overview, Users, Host Registry, Scans,
Analytics, System, Invoices, Messages, My Account and Notifications, and the
deep legacy screens are linked by their existing callbacks.
"""
import csv
import io
import json
import logging
from datetime import datetime, timezone, timedelta

from database.db import get_db, now_iso
from bot.menu_v3.common import (
    PER_PAGE, btn, keyboard, pager_row, encode, decode, paginate, show,
    error_page, empty_page, fmt_date, fmt_datetime, short_stamp, safe_text,
)
from bot.menu_v3 import user as u

logger = logging.getLogger(__name__)


async def _allowed(q, tg_id, *perms):
    from security.auth import is_admin, has_permission, is_primary_owner
    if is_primary_owner(tg_id):
        return True
    if not await is_admin(tg_id):
        text, markup = error_page(
            "Administrator Only",
            "This section is for administrators only.",
            "Open the main menu and use your user tools.",
            menu="v3:menu",
        )
        await show(q, text, markup)
        return False
    if perms:
        for perm in perms:
            if await has_permission(tg_id, perm):
                return True
        text, markup = error_page(
            "Insufficient Permissions",
            "This account lacks the required administrator permission.",
            "Ask the primary owner for the permission, or open another section.",
            back="v3:admin", menu="v3:admin",
        )
        await show(q, text, markup)
        return False
    return True


async def screen_admin_menu(q, context, tg_id):
    if not await _allowed(q, tg_id):
        return
    lines = [
        "🛡️ ADMIN PANEL",
        "",
        "👑 DEIZZEN HOSTINTEL · ADMIN CONTROL CENTER",
        "👉 Choose an administrative section below.",
    ]
    buttons = [
        btn("📊 Overview", "v3:admin:ov"),
        btn("👥 Users", "v3:admin:users:pending:1"),
        btn("🗄️ Host Registry", "v3:admin:regh:1"),
        btn("🛰️ Scans", "v3:admin:scans:running:1"),
        btn("📈 Analytics", "v3:admin:an:7"),
        btn("⚙️ System", "v3:admin:sys"),
        btn("🧾 Invoices", "v3:admin:inv"),
        btn("📣 Messages", "v3:admin:msg"),
        btn("👤 My Account", "v3:admin:acct"),
        btn("🔔 Notifications", "v3:admin:notif:all:1"),
    ]
    await show(q, "\n".join(lines), keyboard(buttons, menu="v3:admin"))


async def screen_admin_overview(q, context, tg_id):
    if not await _allowed(q, tg_id):
        return
    db = await get_db()
    today = datetime.now(timezone.utc).date().isoformat()
    users = int((await db.fetchone("SELECT COUNT(*) c FROM users") or {}).get("c") or 0)
    active = int((await db.fetchone(
        "SELECT COUNT(*) c FROM users WHERE state='APPROVED'") or {}).get("c") or 0)
    scans_today = int((await db.fetchone(
        "SELECT COUNT(*) c FROM scan_jobs WHERE created_at>=?", (today,)) or {}).get("c") or 0)
    open_requests = int(((await db.fetchone(
        "SELECT COUNT(*) c FROM user_requests WHERE status IN ('PENDING','UNRESOLVED')")
    ) or {}).get("c") or 0)
    proofs = int(((await db.fetchone(
        "SELECT COUNT(*) c FROM invoice_payments WHERE status='PENDING_REVIEW'")
    ) or {}).get("c") or 0)
    health = "🟢 Healthy"
    try:
        await db.fetchone("SELECT 1")
        from security.lockdown import is_lockdown_active
        if await is_lockdown_active():
            health = "🔴 Lockdown Active"
    except Exception:
        health = "🔴 Database Check Failed"
    lines = [
        "📊 ADMIN OVERVIEW",
        "",
        "👥 Users: %d · 🟢 Active: %d" % (users, active),
        "🛰️ Scans today: %d" % scans_today,
        "🎫 Open requests: %d" % open_requests,
        "⏳ Proofs waiting: %d" % proofs,
        "❤️ System health: %s" % health,
    ]
    buttons = [
        btn("👥 Users", "v3:admin:users:pending:1"),
        btn("🎫 Support Tickets", "v3:admin:reqinbox:open:1"),
        btn("🧾 Invoice Proofs", "admin:inv:proofs"),
        btn("🛰️ Scans Today", "v3:admin:scans:today:1"),
    ]
    await show(q, "\n".join(lines), keyboard(buttons, menu="v3:admin"))


# --- Users ------------------------------------------------------------------

USER_FILTERS = {
    "pending": ("⏳ Pending", ("PENDING",)),
    "approved": ("👍 Approved", ("APPROVED",)),
    "suspended": ("⏸️ Suspended", ("SUSPENDED",)),
    "blocked": ("⛔ Blocked", ("BLOCKED",)),
    "rejected": ("👎 Rejected", ("REJECTED",)),
}


async def screen_admin_users(q, context, tg_id, mode="pending", page=1, query=None):
    if not await _allowed(q, tg_id, "user_management", "request_approval"):
        return
    db = await get_db()
    mode = mode if mode in USER_FILTERS else "pending"
    # normalize legacy mode names
    if mode == "active":
        mode = "approved"
    label, states = USER_FILTERS[mode]
    params = list(states)
    where = "state IN (%s)" % ",".join("?" for _ in states)
    if query:
        where = "(username LIKE ? OR display_name LIKE ? OR CAST(telegram_id AS TEXT) LIKE ?)"
        like = "%%%s%%" % query
        params = [like, like, like]
    rows = await db.fetchall(
        "SELECT * FROM users WHERE " + where + " ORDER BY id DESC LIMIT 500",
        tuple(params),
    )
    shown, page, pages, total = paginate(rows, page)
    # summary counts
    all_users = await db.fetchall("SELECT state, last_activity FROM users")
    total_users = len(all_users)
    from datetime import datetime, timedelta
    today = datetime.utcnow().date()
    active_today = 0
    counts = {"PENDING":0,"APPROVED":0,"SUSPENDED":0,"BLOCKED":0,"REJECTED":0}
    for r in all_users:
        st = str(r.get("state") or "").upper()
        if st in counts:
            counts[st]+=1
        la = r.get("last_activity")
        try:
            if la and str(la)[:10] == str(today):
                active_today += 1
        except Exception:
            pass
    lines = [
        "👥 USERS",
        "",
        "📊 Total: %d" % total_users,
        "🟢 Active today: %d" % active_today,
        "⏳ Pending: %d" % counts["PENDING"],
        "👍 Approved: %d" % counts["APPROVED"],
        "⏸️ Suspended: %d" % counts["SUSPENDED"],
        "⛔ Blocked: %d" % counts["BLOCKED"],
        "👎 Rejected: %d" % counts["REJECTED"],
    ]
    if query:
        lines.append("🔎 Search: %s" % safe_text(query))
    lines.append("")
    lines.append("🗂️ View: %s · 📊 %d users" % (label, total))
    buttons = [
        btn("⏳ Pending", "v3:admin:users:pending:1"),
        btn("👍 Approved", "v3:admin:users:approved:1"),
        btn("⏸️ Suspended", "v3:admin:users:suspended:1"),
        btn("⛔ Blocked", "v3:admin:users:blocked:1"),
        btn("👎 Rejected", "v3:admin:users:rejected:1"),
        btn("🔎 Search", "v3:admin:usearch"),
    ]
    if not shown:
        lines += ["📭 No users in this view.", "👉 Choose another view or run a search."]
    for row in shown:
        state = u.STATE_WORD.get(str(row.get("state") or "").upper(), "⚪ Unknown")
        name = u._user_name(row, "-")
        lines.append("- 👤 %s · @%s · %s" % (name, row.get("username") or "-", state))
        lines.append("  🆔 %s · 📅 %s" % (row.get("telegram_id"), fmt_date(row.get("created_at"))))
        buttons.append(btn("👤 %s · %s" % (str(name)[:22], state.split(" ", 1)[0]),
                           "v3:admin:user:%s" % row.get("telegram_id")))
    pager = pager_row("v3:admin:users:%s" % mode, page, pages)
    await show(q, "\n".join(lines), keyboard(buttons, pager=pager, menu="v3:admin"))


async def screen_admin_user(q, context, tg_id, target_id):
    if not await _allowed(q, tg_id, "user_management", "request_approval"):
        return
    db = await get_db()
    user = await db.fetchone("SELECT * FROM users WHERE telegram_id=?", (int(target_id),))
    if not user:
        text, markup = error_page(
            "User Not Found", "That Telegram ID has no user record.",
            "Open Users and choose a user from the list.",
            back="v3:admin:users:pending:1", menu="v3:admin",
        )
        await show(q, text, markup)
        return
    scans = int((await db.fetchone(
        "SELECT COUNT(*) c FROM scan_jobs WHERE user_telegram_id=?", (target_id,)) or {}).get("c") or 0)
    discoveries = int((await db.fetchone(
        "SELECT COUNT(*) c FROM discovery_sessions WHERE user_telegram_id=?", (target_id,)) or {}).get("c") or 0)
    images = int((await db.fetchone(
        "SELECT COUNT(*) c FROM image_scans WHERE user_telegram_id=?", (target_id,)) or {}).get("c") or 0)
    requests = int((await db.fetchone(
        "SELECT COUNT(*) c FROM user_requests WHERE user_telegram_id=?", (target_id,)) or {}).get("c") or 0)
    invoices = int((await db.fetchone(
        "SELECT COUNT(*) c FROM invoices WHERE customer_telegram_id=?", (target_id,)) or {}).get("c") or 0)
    state = u.STATE_WORD.get(str(user.get("state") or "").upper(), "⚪ Unknown")
    lines = [
        "👤 USER CARD",
        "",
        "🏷️ Name: %s" % safe_text(u._user_name(user, "-")),
        "👤 Username: @%s" % (user.get("username") or "-"),
        "🆔 Telegram ID: %s" % user.get("telegram_id"),
        "📊 Status: %s" % state,
        "📅 Joined: %s" % fmt_date(user.get("created_at")),
        "🕘 Last activity: %s" % fmt_datetime(user.get("last_activity")),
        "🛰️ Scans: %d" % scans,
        "🌐 Discoveries: %d" % discoveries,
        "🖼️ Images: %d" % images,
        "🎫 Requests: %d" % requests,
        "🧾 Invoices: %d" % invoices,
        "",
        "👉 Choose an action below. Actions ask for confirmation first.",
    ]
    buttons = []
    state_code = str(user.get("state") or "").upper()
    if state_code == "PENDING":
        buttons.append(btn("👍 Approve", "v3:admin:uconf:approve:%s" % target_id))
        buttons.append(btn("👎 Reject", "v3:admin:uconf:reject:%s" % target_id))
    if state_code != "APPROVED":
        buttons.append(btn("♻️ Activate", "v3:admin:uconf:activate:%s" % target_id))
    if state_code != "SUSPENDED":
        buttons.append(btn("⏸️ Suspend", "v3:admin:uconf:suspend:%s" % target_id))
    if state_code != "BLOCKED":
        buttons.append(btn("⛔ Block", "v3:admin:uconf:block:%s" % target_id))
    buttons.append(btn("🕘 Activity", "v3:admin:uact:%s" % target_id))
    buttons.append(btn("📄 More User Tools", "admin:ua:user:%s" % target_id))
    await show(q, "\n".join(lines), keyboard(
        buttons, back="v3:admin:users:pending:1", menu="v3:admin"))


async def screen_admin_user_activity(q, context, tg_id, target_id):
    if not await _allowed(q, tg_id, "user_management", "request_approval"):
        return
    db = await get_db()
    user = await db.fetchone("SELECT * FROM users WHERE telegram_id=?", (int(target_id),))
    if not user:
        text, markup = error_page(
            "User Not Found", "That Telegram ID has no user record.",
            "Open Users and choose a user from the list.",
            back="v3:admin:users:pending:1", menu="v3:admin",
        )
        await show(q, text, markup)
        return
    scans = await db.fetchall(
        "SELECT job_id, scan_type, status, target, created_at FROM scan_jobs WHERE user_telegram_id=? ORDER BY id DESC LIMIT 20",
        (int(target_id),))
    audits = await db.fetchall(
        "SELECT action, target_type, created_at FROM audit_logs WHERE actor_telegram_id=? ORDER BY id DESC LIMIT 20",
        (int(target_id),))
    lines = ["🕘 USER ACTIVITY", "", "🆔 User: %s" % target_id, ""]
    # merge by created_at descending
    items = []
    for r in scans:
        items.append((r.get("created_at"), "Scan %s · %s · %s" % (r.get("job_id"), r.get("scan_type"), r.get("status"))))
    for r in audits:
        items.append((r.get("created_at"), "Account: %s · %s" % (r.get("action"), r.get("target_type"))))
    items.sort(key=lambda x: str(x[0] or ""), reverse=True)
    if not items:
        lines.append("📭 No recent activity.")
    else:
        for _, txt in items[:20]:
            lines.append("• " + str(txt))
    await show(q, "\n".join(lines), keyboard(
        [btn("👤 Back to User", "v3:admin:user:%s" % target_id)],
        back="v3:admin:user:%s" % target_id, menu="v3:admin"))


ACTION_WORD = {
    "approve": ("✅ APPROVE USER", "APPROVED", "approve"),
    "reject": ("👎 REJECT USER", "REJECTED", "reject"),
    "activate": ("♻️ ACTIVATE USER", "APPROVED", "activate"),
    "suspend": ("⏸️ SUSPEND USER", "SUSPENDED", "suspend"),
    "block": ("⛔ BLOCK USER", "BLOCKED", "block"),
}


async def screen_admin_user_confirm(q, context, tg_id, action, target_id):
    if not await _allowed(q, tg_id, "user_management", "request_approval",
                          "blocking_suspension"):
        return
    info = ACTION_WORD.get(action)
    if not info:
        text, markup = error_page(
            "Unknown Action", "That user action is not supported.",
            "Open the user card and choose a valid action.",
            back="v3:admin:user:%s" % target_id, menu="v3:admin",
        )
        await show(q, text, markup)
        return
    title, _state, _verb = info
    lines = [
        title,
        "",
        "🆔 User: %s" % target_id,
        "⚠️ This action changes the account access now.",
        "",
        "👉 Press 👍 Confirm to continue or ❌ Cancel to keep the current state.",
    ]
    buttons = [
        btn("👍 Confirm", "v3:admin:udoa:%s:%s" % (action, target_id)),
        btn("❌ Cancel", "v3:admin:user:%s" % target_id),
    ]
    await show(q, "\n".join(lines), keyboard(
        buttons, back="v3:admin:user:%s" % target_id, menu="v3:admin"))


async def screen_admin_user_do(q, context, tg_id, action, target_id):
    if not await _allowed(q, tg_id, "user_management", "request_approval",
                          "blocking_suspension"):
        return
    info = ACTION_WORD.get(action)
    if not info:
        await screen_admin_user(q, context, tg_id, target_id)
        return
    from security.auth import set_user_state
    from bot.menu_v3.alerts import alert_user
    title, new_state, verb = info
    # Already-processed guard for approval/rejection
    db = await get_db()
    user = await db.fetchone("SELECT state FROM users WHERE telegram_id=?", (int(target_id),))
    cur = str((user or {}).get("state") or "").upper()
    if action in ("approve", "reject") and cur not in ("PENDING",):
        text, markup = error_page(
            "Already Processed", "This request is no longer pending (current: %s)." % cur,
            "Open the user card to review the current state.",
            back="v3:admin:user:%s" % target_id, menu="v3:admin",
        )
        await show(q, text, markup)
        return
    try:
        await set_user_state(int(target_id), new_state, actor_id=tg_id,
                             reason="Administrator action: %s" % action)
    except Exception as exc:
        text, markup = error_page(
            "Action Failed", str(exc)[:200],
            "Open the user card and try again.",
            back="v3:admin:user:%s" % target_id, menu="v3:admin",
        )
        await show(q, text, markup)
        return
    await alert_user(
        int(target_id), "access_change", "Account access changed",
        "Your account status is now %s." % new_state,
        "🔔 ACCESS UPDATE\n📊 New status: %s\n👉 Open My Account to see your account." % new_state,
        dedupe_key="v3_access:%s:%s:%s" % (target_id, new_state, now_iso()),
        ref_type="user", ref_id=str(target_id),
    )
    lines = [
        title,
        "",
        "✅ Done",
        "🆔 User: %s" % target_id,
        "📊 New status: %s" % u.STATE_WORD.get(new_state, new_state),
    ]
    await show(q, "\n".join(lines), keyboard(
        [btn("👤 Open User Card", "v3:admin:user:%s" % target_id),
         btn("👥 Users", "v3:admin:users:pending:1")],
        menu="v3:admin"))


async def screen_admin_user_search_results(q_or_update, tg_id, query):
    db = await get_db()
    like = "%%%s%%" % str(query or "").strip()
    rows = await db.fetchall(
        "SELECT * FROM users WHERE username LIKE ? OR display_name LIKE ? "
        "OR CAST(telegram_id AS TEXT) LIKE ? ORDER BY id DESC LIMIT 100",
        (like, like, like),
    )
    lines = [
        "🔎 USER SEARCH",
        "",
        "🔤 Query: %s · 📊 %d results" % (safe_text(query), len(rows)),
        "",
    ]
    buttons = [
        btn("🔎 Search Again", "v3:admin:usearch"),
        btn("👥 Users", "v3:admin:users:pending:1"),
    ]
    if not rows:
        lines += ["📭 No users match this search.", "👉 Try another name, username or ID."]
    for row in rows:
        state = u.STATE_WORD.get(str(row.get("state") or "").upper(), "⚪ Unknown")
        lines.append("- 👤 %s · @%s · %s · 🆔 %s" % (
            u._user_name(row, "-"), row.get("username") or "-", state, row.get("telegram_id")))
        buttons.append(btn("👤 %s · 🆔 %s" % (u._user_name(row, "-")[:20], row.get("telegram_id")),
                           "v3:admin:user:%s" % row.get("telegram_id")))
    return "\n".join(lines), keyboard(buttons, menu="v3:admin")


# --- Host Registry ----------------------------------------------------------

async def _registry_rows(filter_mode="all"):
    db = await get_db()
    rows = await db.fetchall(
        "SELECT * FROM registry_entries ORDER BY registry_number ASC LIMIT 1000")
    if filter_mode == "active":
        rows = [r for r in rows if str(r.get("status") or "ACTIVE").upper() == "ACTIVE"]
    elif filter_mode == "monitoring":
        rows = [r for r in rows if int(r.get("monitoring_enabled") or 0)]
    elif filter_mode == "issues":
        rows = [r for r in rows if str(r.get("verification_status") or "").upper() not in
                ("", "VERIFIED", "UNVERIFIED")]
    return rows


def _registry_groups(rows):
    groups = {}
    for row in rows:
        root, _norm = u._parse_root(row.get("host"))
        root = root or str(row.get("host") or "")
        group = groups.setdefault(root, {"root": root, "entries": []})
        group["entries"].append(row)
    result = list(groups.values())
    result.sort(key=lambda g: g["root"])
    return result


async def screen_registry(q, context, tg_id, page=1, filter_mode="all", query=None):
    if not await _allowed(q, tg_id, "source_management", "scan_management"):
        return
    rows = await _registry_rows(filter_mode)
    if query:
        ql = str(query).lower()
        rows = [r for r in rows if ql in str(r.get("host") or "").lower()]
    groups = _registry_groups(rows)
    shown, page, pages, total = paginate(groups, page)
    filter_word = {"all": "All", "active": "Active", "monitoring": "Monitored",
                   "issues": "Issues"}.get(filter_mode, "All")
    lines = [
        "🗄️ HOST REGISTRY",
        "",
        "🌐 %d root domains · 🧰 Filter: %s" % (total, filter_word),
    ]
    if query:
        lines.append("🔎 Search: %s" % safe_text(query))
    lines.append("")
    buttons = [
        btn("🔎 Search", "v3:admin:regsearch"),
        btn("🧰 Filter", "v3:admin:regf"),
        btn("⬇️ Export", "v3:admin:regexp"),
    ]
    if not shown:
        lines += ["📭 No registry hosts in this view.", "👉 Change the filter or run a search."]
    for group in shown:
        lines.append("🌐 %s · 📊 %d hosts" % (group["root"], len(group["entries"])))
        buttons.append(btn("🌐 %s · 📊 %d" % (group["root"][:28], len(group["entries"])),
                           "v3:admin:reg:%s:1" % encode(group["root"])))
    pager = pager_row("v3:admin:regh", page, pages)
    await show(q, "\n".join(lines), keyboard(buttons, pager=pager, menu="v3:admin"))


async def screen_registry_filter(q, context, tg_id):
    if not await _allowed(q, tg_id, "source_management", "scan_management"):
        return
    lines = [
        "🧰 HOST REGISTRY FILTER",
        "",
        "👉 Choose a filter for the registry list.",
    ]
    buttons = [
        btn("🗃️ All", "v3:admin:regf:all"),
        btn("🟢 Active", "v3:admin:regf:active"),
        btn("📡 Monitored", "v3:admin:regf:monitoring"),
        btn("⚠️ Issues", "v3:admin:regf:issues"),
    ]
    await show(q, "\n".join(lines), keyboard(
        buttons, back="v3:admin:regh:1", menu="v3:admin"))


async def screen_registry_root(q, context, tg_id, root_enc, page=1):
    if not await _allowed(q, tg_id, "source_management", "scan_management"):
        return
    root = decode(root_enc)
    rows = await _registry_rows("all")
    entries = [r for r in rows if (u._parse_root(r.get("host"))[0] or r.get("host")) == root]
    entries.sort(key=lambda r: (str(r.get("host")) != root, str(r.get("host"))))
    shown, page, pages, total = paginate(entries, page)
    lines = [
        "🌐 %s" % root,
        "",
        "📊 %d hosts in registry" % total,
        "",
        "👉 Choose a host to open its detail.",
    ]
    buttons = []
    if not shown:
        lines += ["📭 No registry entries for this root.", "👉 Open Host Registry to pick another root."]
    for row in shown:
        lines.append("- 🖥️ %s · 🆔 #%s" % (row.get("host"), row.get("registry_number")))
        buttons.append(btn("🖥️ %s" % str(row.get("host"))[:32],
                           "v3:admin:host:%s" % row.get("registry_number")))
    pager = pager_row("v3:admin:reg:%s" % root_enc, page, pages)
    await show(q, "\n".join(lines), keyboard(buttons, pager=pager, menu="v3:admin"))


async def screen_host_detail(q, context, tg_id, registry_number):
    if not await _allowed(q, tg_id, "source_management", "scan_management"):
        return
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM registry_entries WHERE registry_number=?",
        (registry_number,),
    )
    if not row:
        text, markup = error_page(
            "Host Not Found", "That registry number does not exist.",
            "Open Host Registry and choose a host from the list.",
            back="v3:admin:regh:1", menu="v3:admin",
        )
        await show(q, text, markup)
        return
    host_row = {}
    job_id = row.get("last_scan_id")
    if job_id:
        host_row = await db.fetchone(
            "SELECT * FROM host_scan_results WHERE job_id=? ORDER BY id DESC LIMIT 1",
            (job_id,),
        ) or {}
    history = await db.fetchall(
        "SELECT * FROM registry_history WHERE registry_number=? ORDER BY id DESC LIMIT 5",
        (registry_number,),
    )
    lines = [
        "🖥️ HOST DETAIL",
        "",
        "🌐 Host: %s" % row.get("host"),
        "🆔 Registry: #%s" % row.get("registry_number"),
        "📡 IP: %s" % (row.get("resolved_ip") or host_row.get("ip_address") or "-"),
        "🧭 DNS: A %s · CNAME %s" % (host_row.get("dns_a") or "-",
                                     host_row.get("dns_cname") or "-"),
        "🔐 HTTP: %s · HTTPS: %s" % (row.get("http_status") or host_row.get("http_status") or "-",
                                     row.get("https_status") or host_row.get("https_status") or "-"),
        "🧱 Server: %s" % (row.get("server_tech") or host_row.get("server_header") or "-"),
        "🔒 TLS: %s" % (row.get("verification_status") or "-"),
        "🚪 Ports: %s" % (row.get("working_subdomains") or "-"),
        "📊 Classification: %s" % (row.get("classification") or "-"),
        "🗂️ Subdomains: %s" % (row.get("subdomain_count") if row.get("subdomain_count") is not None else "-"),
        "🛰️ Last scan: %s · %s" % (row.get("last_scan_type") or "-",
                                    fmt_datetime(row.get("last_scan_at") or row.get("last_verified"))),
        "",
        "📜 History:",
    ]
    if not history:
        lines.append("- No history rows yet.")
    for item in history:
        lines.append("- 🕘 %s · %s · %s" % (
            short_stamp(item.get("changed_at")), item.get("change_type"),
            item.get("field_name") or "-"))
    buttons = []
    if job_id:
        buttons.append(btn("📄 Open Last Scan", "scanview:%s:menu" % job_id))
    root, _ = u._parse_root(row.get("host"))
    if root:
        buttons.append(btn("🗄️ Back to %s" % root[:24], "v3:admin:reg:%s:1" % encode(root)))
    await show(q, "\n".join(lines), keyboard(buttons, menu="v3:admin"))


async def _scan_result_for_export(job_id):
    if not job_id:
        return {}
    db = await get_db()
    row = await db.fetchone(
        "SELECT result_json FROM scan_jobs WHERE job_id=? ORDER BY id DESC LIMIT 1",
        (job_id,),
    )
    result = {}
    if row and row.get("result_json"):
        try:
            parsed = json.loads(row.get("result_json") or "{}")
            if isinstance(parsed, dict):
                result = parsed
        except Exception:
            result = {}
    if not result:
        try:
            from bot.scan_cache import load_scan
            cached = await load_scan(job_id)
            if cached and isinstance(cached.get("result"), dict):
                result = cached["result"]
        except Exception:
            result = {}
    return result if isinstance(result, dict) else {}


def _registry_fallback_scan(entry):
    host = entry.get("host") or "-"
    ip = entry.get("resolved_ip")
    dns = {"A": {"values": [ip]}} if ip else {}
    http = {}
    if entry.get("http_status") is not None:
        http["http_status"] = entry.get("http_status")
    if entry.get("https_status") is not None:
        http["https_status"] = entry.get("https_status")
    if entry.get("server_tech"):
        http["server_header"] = entry.get("server_tech")
    return {
        "host": host, "target": host, "dns": dns, "http": http,
        "server_tech": {"technologies": [entry.get("server_tech")]} if entry.get("server_tech") else {},
        "timestamp": entry.get("last_scan_at") or entry.get("last_verified"),
        "status": entry.get("status") or entry.get("verification_status"),
        "job_id": entry.get("last_scan_id"),
    }


async def registry_export_rows(include_subdomains=False):
    from reports.approved_export import approved_row, verified_subdomain_rows
    entries = await _registry_rows("all")
    rows = []
    for entry in entries:
        job_id = entry.get("last_scan_id")
        result = await _scan_result_for_export(job_id)
        if not result:
            result = _registry_fallback_scan(entry)
        else:
            fallback = _registry_fallback_scan(entry)
            result = {**fallback, **result}
            result.setdefault("host", entry.get("host"))
        if include_subdomains:
            for sub_row in verified_subdomain_rows(result, job_id=job_id):
                sub_row = list(sub_row)
                sub_row[0] = str(len(rows) + 1)
                rows.append(sub_row)
        else:
            rows.append(approved_row(result, job_id=job_id, number=len(rows) + 1))
    return rows


async def send_registry_export(q, context, tg_id, fmt="menu"):
    if not await _allowed(q, tg_id, "source_management", "scan_management"):
        return
    fmt = str(fmt or "menu").lower()
    if fmt == "menu":
        lines = [
            "⬇️ REGISTRY EXPORT",
            "",
            "ℹ️ Main file: one row per registered host scan.",
            "ℹ️ Verified live subdomains: admin-only separate file.",
            "",
            "👉 Choose a format below.",
        ]
        buttons = [
            btn("📗 Excel", "v3:admin:regexp:xlsx"),
            btn("📘 CSV", "v3:admin:regexp:csv"),
            btn("🗂️ Subs Excel", "v3:admin:regexp:subs:xlsx"),
            btn("🗂️ Subs CSV", "v3:admin:regexp:subs:csv"),
        ]
        await show(q, "\n".join(lines), keyboard(
            buttons, back="v3:admin:regh:1", menu="v3:admin"))
        return
    include_subdomains = fmt.startswith("subs:")
    actual = fmt.split(":", 1)[1] if include_subdomains else fmt
    if actual not in ("xlsx", "csv"):
        actual = "xlsx"
    rows = await registry_export_rows(include_subdomains=include_subdomains)
    from reports.approved_export import approved_csv, approved_xlsx
    if actual == "csv":
        doc = approved_csv(rows)
        filename = "verified-subdomains.csv" if include_subdomains else "host-registry.csv"
    else:
        doc = approved_xlsx(
            rows, sheet_title="Verified Subdomains" if include_subdomains else "Host Registry")
        filename = "verified-subdomains.xlsx" if include_subdomains else "host-registry.xlsx"
    buffer = io.BytesIO(doc)
    buffer.name = filename
    controls = keyboard([btn("🗄️ Host Registry", "v3:admin:regh:1")], menu="v3:admin")
    await q.message.reply_document(document=buffer, filename=filename,
                                   reply_markup=controls)
    await show(q, "\n".join([
        "⬇️ REGISTRY EXPORT",
        "",
        "✅ Sent %s · 📊 %d rows" % (filename, len(rows)),
        "👉 Use the buttons below to return.",
    ]), controls)


async def send_scan_export(q, context, tg_id, job_id, fmt="xlsx"):
    """Admin scan list export of the approved layout, or verified subdomains."""
    if not await _allowed(q, tg_id, "scan_management", "scan_cancellation"):
        return
    fmt = str(fmt or "xlsx").lower()
    subs = fmt.startswith("subs")
    actual = "csv" if fmt.endswith("csv") else "xlsx"
    result = await _scan_result_for_export(job_id)
    if not result:
        text, markup = error_page(
            "Export Not Available", "This scan has no stored result yet.",
            "Wait for the scan to finish, then export it again.",
            menu="v3:admin",
        )
        await show(q, text, markup)
        return
    if subs:
        from bot.report_export import build_subdomain_export
        cached = {"result": result, "kind": "HOST_SCAN"}
        built = await build_subdomain_export(job_id, actual, cached=cached)
    else:
        from bot.report_export import build_scan_export
        cached = {"result": result, "kind": str(result.get("scan_type") or "HOST_SCAN")}
        built = await build_scan_export(job_id, actual, cached=cached)
    if not built:
        text, markup = error_page(
            "Export Not Available", "This scan could not be exported.",
            "Open the scan again and try another format.", menu="v3:admin",
        )
        await show(q, text, markup)
        return
    doc, filename = built[0], built[1]
    buffer = io.BytesIO(doc)
    buffer.name = filename
    controls = keyboard(
        [btn("🛰️ Scans", "v3:admin:scans:7days:1")], menu="v3:admin")
    await q.message.reply_document(document=buffer, filename=filename,
                                   reply_markup=controls)
    await show(q, "\n".join([
        "⬇️ SCAN EXPORT",
        "",
        "✅ Sent %s" % filename,
        "👉 Use the buttons below to return.",
    ]), controls)


# --- Scans ------------------------------------------------------------------

SCAN_FILTERS = ("running", "today", "7days", "failed")


async def screen_admin_scans(q, context, tg_id, mode="running", page=1):
    if not await _allowed(q, tg_id, "scan_management", "scan_cancellation"):
        return
    db = await get_db()
    mode = mode if mode in SCAN_FILTERS else "running"
    now = datetime.now(timezone.utc)
    if mode == "running":
        where, params = "status IN ('RUNNING','PENDING','STARTED')", ()
    elif mode == "today":
        where, params = "created_at>=?", (now.date().isoformat(),)
    elif mode == "7days":
        where, params = "created_at>=?", ((now - timedelta(days=7)).isoformat(),)
    else:
        where, params = "status IN ('FAILED','ERROR','CANCELLED','INTERRUPTED')", ()
    rows = await db.fetchall(
        "SELECT * FROM scan_jobs WHERE " + where + " ORDER BY id DESC LIMIT 500",
        params,
    )
    shown, page, pages, total = paginate(rows, page)
    label = {"running": "🏃 Running", "today": "📅 Today", "7days": "🗓️ Last 7 Days",
             "failed": "❌ Failed"}[mode]
    lines = [
        "🛰️ SCANS",
        "",
        "🗂️ View: %s · 📊 %d scans" % (label, total),
        "",
    ]
    buttons = [
        btn("🏃 Running", "v3:admin:scans:running:1"),
        btn("📅 Today", "v3:admin:scans:today:1"),
        btn("🗓️ Last 7 Days", "v3:admin:scans:7days:1"),
        btn("❌ Failed", "v3:admin:scans:failed:1"),
    ]
    if not shown:
        lines += ["📭 No scans in this view.", "👉 Choose another view above."]
    for row in shown:
        lines.append("- %s · %s · %s" % (row.get("scan_type"), row.get("target"),
                                         u._status_mark(row.get("status"))))
        lines.append("  🆔 %s · 🕘 %s" % (row.get("job_id"), short_stamp(row.get("created_at"))))
        buttons.append(btn("📄 %s · %s" % (str(row.get("target"))[:22],
                                           short_stamp(row.get("created_at"))),
                           "admin:ops:detail:%s" % row.get("job_id")))
        buttons.append(btn("📗 Excel", "v3:admin:sexp:%s:xlsx" % row.get("job_id")))
        buttons.append(btn("📘 CSV", "v3:admin:sexp:%s:csv" % row.get("job_id")))
        buttons.append(btn("🗂️ Live Subs Excel", "v3:admin:sexp:%s:subsxlsx" % row.get("job_id")))
        buttons.append(btn("🗂️ Live Subs CSV", "v3:admin:sexp:%s:subscsv" % row.get("job_id")))
    pager = pager_row("v3:admin:scans:%s" % mode, page, pages)
    await show(q, "\n".join(lines), keyboard(buttons, pager=pager, menu="v3:admin"))


# --- Analytics --------------------------------------------------------------

async def _analytics_data(days):
    db = await get_db()
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    rows = await db.fetchall(
        "SELECT scan_type, status FROM scan_jobs WHERE created_at>=?", (since,))
    by_type = {}
    by_status = {}
    for row in rows:
        kind = str(row.get("scan_type") or "UNKNOWN")
        status = str(row.get("status") or "UNKNOWN").upper()
        by_type[kind] = by_type.get(kind, 0) + 1
        by_status[status] = by_status.get(status, 0) + 1
    return len(rows), by_type, by_status, rows


async def screen_admin_analytics(q, context, tg_id, days=7):
    if not await _allowed(q, tg_id, "reports_analytics"):
        return
    days = 30 if int(days or 7) == 30 else 7
    total, by_type, by_status, _rows = await _analytics_data(days)
    lines = [
        "📈 ANALYTICS",
        "",
        "🗓️ Last %d days · 📊 %d scans" % (days, total),
        "",
        "🧩 By type:",
    ]
    if not by_type:
        lines.append("- No scans in this period.")
    for kind, count in sorted(by_type.items()):
        lines.append("- 🛰️ %s: %d" % (kind, count))
    lines += ["", "📊 By status:"]
    if not by_status:
        lines.append("- No scans in this period.")
    for status, count in sorted(by_status.items()):
        lines.append("- %s %s: %d" % (u._status_mark(status).split(" ", 1)[0], status, count))
    lines += ["", "👉 Choose a range or export the data."]
    buttons = [
        btn("📅 7 Days", "v3:admin:an:7"),
        btn("🗓️ 30 Days", "v3:admin:an:30"),
        btn("⬇️ Export CSV", "v3:admin:anexp:%d" % days),
        btn("📊 Scans Overview", "v3:admin:scans:7days:1"),
    ]
    await show(q, "\n".join(lines), keyboard(buttons, menu="v3:admin"))


async def send_analytics_export(q, context, tg_id, days):
    if not await _allowed(q, tg_id, "reports_analytics"):
        return
    days = 30 if int(days or 7) == 30 else 7
    total, by_type, by_status, _rows = await _analytics_data(days)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["Section", "Key", "Count"])
    for kind, count in sorted(by_type.items()):
        writer.writerow(["type", kind, count])
    for status, count in sorted(by_status.items()):
        writer.writerow(["status", status, count])
    writer.writerow(["total", "scans", total])
    doc = io.BytesIO(("\ufeff" + buffer.getvalue()).encode("utf-8"))
    controls = keyboard([btn("📈 Analytics", "v3:admin:an:%d" % days)], menu="v3:admin")
    await q.message.reply_document(document=doc, filename="analytics-%dd.csv" % days,
                                   reply_markup=controls)
    await show(q, "\n".join([
        "⬇️ ANALYTICS EXPORT",
        "",
        "✅ Sent analytics-%dd.csv · 📊 %d scans" % (days, total),
        "👉 Use the buttons below to return.",
    ]), controls)


# --- System -----------------------------------------------------------------

SYSTEM_LINKS = [
    ("🔧 General Settings", "admin:sys:settings"),
    ("🛡️ Security Policies", "admin:sys:security"),
    ("💳 Payment Instructions", "v3:admin:sys:pay"),
    ("😀 Emoji Manager", "admin:sys:config:emoji"),
    ("🧩 Providers", "admin:sys:providers"),
    ("🔔 Notifications", "admin:sys:notifications"),
    ("📣 Announcements", "admin:sys:ann"),
    ("🗂️ Notification Policies", "admin:sys:notifpol"),
    ("📨 Delivery History", "admin:sys:nd:1"),
    ("📜 Notification Templates", "admin:sys:ntpl"),
    ("🕵️ Audit Logs", "admin:sys:audit:all:1"),
    ("🗄️ Database", "admin:sys:db"),
    ("💾 Backups", "admin:sys:backups"),
    ("🧹 Retention", "admin:sys:retention"),
    ("🛠️ Maintenance", "admin:sys:maintenance"),
    ("📱 App Info", "admin:sys:app"),
    ("🧩 All Admin Sections", "admin:features"),
]


async def screen_system(q, context, tg_id):
    if not await _allowed(q, tg_id, "system_operations", "system_settings"):
        return
    lines = [
        "⚙️ SYSTEM ADMINISTRATION",
    ]
    buttons = [btn(label, cb) for label, cb in SYSTEM_LINKS]
    await show(q, "\n".join(lines), keyboard(buttons, menu="v3:admin"))


async def screen_payment_instructions(q, context, tg_id):
    if not await _allowed(q, tg_id, "system_operations", "system_settings"):
        return
    db = await get_db()
    row = await db.fetchone(
        "SELECT value FROM system_settings WHERE key='payment_instructions'")
    current = str((row or {}).get("value") or "").strip()
    lines = [
        "💳 PAYMENT INSTRUCTIONS",
        "",
        "📝 Current instructions: %s" % (current if current else "Not set"),
        "",
        "👉 Press ✏️ Edit to set the text users see under How to Pay.",
        "ℹ️ Nothing is invented: users see no details until you save them.",
    ]
    buttons = [btn("✏️ Edit", "v3:admin:sys:pay:edit")]
    await show(q, "\n".join(lines), keyboard(buttons, menu="v3:admin"))


async def start_payment_edit(q, context, tg_id):
    if not await _allowed(q, tg_id, "system_operations", "system_settings"):
        return
    user_data = getattr(context, "user_data", None)
    if user_data is not None:
        user_data["v3_flow"] = {"kind": "adm_payment_info"}
    lines = [
        "💳 EDIT PAYMENT INSTRUCTIONS",
        "",
        "👉 Send the payment instructions as your next message.",
        "ℹ️ This text is shown to users on issued invoices.",
    ]
    await show(q, "\n".join(lines), keyboard(
        [btn("❌ Cancel", "v3:admin:sys:pay")], menu="v3:admin"))


# --- Invoices admin ---------------------------------------------------------

INVOICE_LINKS = [
    ("➕ Create", "admin:inv:new"),
    ("📝 Drafts", "admin:invx:status:draft:1"),
    ("🟡 Unpaid", "admin:invx:status:unpaid:1"),
    ("⏳ Proofs", "admin:inv:proofs"),
    ("🟢 Paid", "admin:invx:status:paid:1"),
    ("⏰ Overdue", "admin:invx:status:overdue:1"),
]


async def screen_admin_invoices(q, context, tg_id):
    if not await _allowed(q, tg_id, "invoice_management", "reports_analytics"):
        return
    try:
        from billing import invoices as inv
        summary = await inv.invoice_summary()
        counts = summary["counts"]
        stats = "📝 Drafts: %d · 🟡 Unpaid: %d · ⏳ Proofs: %d · 🟢 Paid: %d · ⏰ Overdue: %d" % (
            counts.get(inv.DRAFT, 0), counts.get(inv.UNPAID, 0),
            summary.get("pending_proofs", 0), counts.get(inv.PAID, 0),
            counts.get(inv.OVERDUE, 0))
    except Exception:
        stats = "⚠️ Invoice summary is not available now."
    lines = [
        "🧾 INVOICES",
        "",
        stats,
        "",
        "👉 Choose an invoice view below.",
    ]
    buttons = [btn(label, cb) for label, cb in INVOICE_LINKS]
    buttons.append(btn("⚙️ Invoice Dashboard", "admin:invoices"))
    await show(q, "\n".join(lines), keyboard(buttons, menu="v3:admin"))


# --- Messages admin ---------------------------------------------------------

async def screen_admin_messages(q, context, tg_id):
    if not await _allowed(q, tg_id, "message_broadcasting", "user_management"):
        return
    lines = [
        "📣 MESSAGES",
        "",
        "👉 Send a message or read the request inbox.",
        "ℹ️ Every send shows a preview and asks for confirmation first.",
    ]
    buttons = [
        btn("✉️ One User", "admin:msg:one:1"),
        btn("📢 All Users", "admin:msg:all"),
        btn("🎫 Support Tickets", "v3:admin:reqinbox:open:1"),
        btn("🕘 Sent", "admin:msg:history"),
    ]
    await show(q, "\n".join(lines), keyboard(buttons, menu="v3:admin"))


async def screen_request_inbox(q, context, tg_id, mode="open", page=1):
    if not await _allowed(q, tg_id, "user_management", "message_broadcasting"):
        return
    db = await get_db()
    if mode == "open":
        rows = await db.fetchall(
            "SELECT * FROM user_requests WHERE status IN ('PENDING','UNRESOLVED') "
            "ORDER BY id DESC LIMIT 500")
    else:
        rows = await db.fetchall("SELECT * FROM user_requests ORDER BY id DESC LIMIT 500")
    shown, page, pages, total = paginate(rows, page)
    lines = [
        "🎫 SUPPORT TICKETS",
        "",
        "📊 %d requests · 🗂️ %s" % (total, "Open" if mode == "open" else "All"),
        "",
    ]
    buttons = [
        btn("🟡 Open", "v3:admin:reqinbox:open:1"),
        btn("🗃️ All", "v3:admin:reqinbox:all:1"),
    ]
    if not shown:
        lines += ["📭 No requests in this view.", "👉 Choose another view above."]
    for row in shown:
        status = str(row.get("status") or "PENDING").upper()
        mark = u.REQUEST_STATUS.get(status, ("⚪", status.title()))[0]
        lines.append("- 🎫 %s · %s %s · %s" % (
            row.get("request_id"), mark, status.title(), row.get("category")))
        lines.append("  📝 %s · 🕘 %s" % (row.get("subject"),
                                          short_stamp(row.get("created_at"))))
        buttons.append(btn("🎫 %s · %s %s" % (row.get("request_id"), mark, status.title()),
                           "v3:admin:req:%s" % row.get("request_id")))
    pager = pager_row("v3:admin:reqinbox:%s" % mode, page, pages)
    await show(q, "\n".join(lines), keyboard(buttons, pager=pager, menu="v3:admin"))


async def screen_admin_request(q, context, tg_id, request_id):
    if not await _allowed(q, tg_id, "user_management", "message_broadcasting"):
        return
    from bot.handlers.requests import get_request
    row = await get_request(request_id)
    if not row:
        text, markup = error_page(
            "Request Not Found", "That request does not exist.",
            "Open the Request Inbox and choose a request from the list.",
            back="v3:admin:reqinbox:open:1", menu="v3:admin",
        )
        await show(q, text, markup)
        return
    lines = u._request_card(row)
    lines += [
        "🆔 User: %s" % row.get("user_telegram_id"),
        "📄 Description: %s" % (row.get("description") or "-"),
        "🔗 Reference: %s" % (row.get("reference") or "-"),
        "",
        "💬 Reply: %s" % (row.get("response") or "No reply yet."),
        "",
        "👉 Choose ↩️ Reply to answer the user or ❌ Mark Unresolved.",
    ]
    buttons = [
        btn("↩️ Reply", "v3:admin:req:reply:%s:RESOLVED" % request_id),
        btn("❌ Mark Unresolved", "v3:admin:req:reply:%s:UNRESOLVED" % request_id),
    ]
    await show(q, "\n".join(lines), keyboard(
        buttons, back="v3:admin:reqinbox:open:1", menu="v3:admin"))


async def start_request_reply(q, context, tg_id, request_id, status):
    if not await _allowed(q, tg_id, "user_management", "message_broadcasting"):
        return
    user_data = getattr(context, "user_data", None)
    if user_data is not None:
        user_data["v3_flow"] = {
            "kind": "adm_req_reply", "request_id": request_id, "status": status,
        }
    lines = [
        "💬 REPLY TO REQUEST",
        "",
        "🎫 %s" % request_id,
        "📊 New status: %s" % status.title(),
        "👉 Type the reply as your next message. The user gets a Telegram alert.",
    ]
    await show(q, "\n".join(lines), keyboard(
        [btn("❌ Cancel", "v3:admin:req:%s" % request_id)], menu="v3:admin"))


async def screen_admin_account(q, context, tg_id):
    if not await _allowed(q, tg_id):
        return
    await u.screen_account(q, context, tg_id)


async def screen_admin_notifications(q, context, tg_id, mode="all", page=1):
    if not await _allowed(q, tg_id):
        return
    await u.screen_notifications(q, context, tg_id, mode, page, admin_ctx=True)
