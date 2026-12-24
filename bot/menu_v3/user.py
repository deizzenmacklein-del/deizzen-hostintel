"""User screens for menu v3: Account, Notifications, Import, Help, Requests, Invoices."""
import logging
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse

from database.db import get_db, now_iso
from notifications import centre
from billing import invoices as inv
from bot.menu_v3.common import (
    PER_PAGE, btn, keyboard, pager_row, encode, decode, paginate, show, answer,
    error_page, empty_page, fmt_date, fmt_datetime, day_label, short_stamp,
    datetime_now, safe_text, nav_rows,
)

logger = logging.getLogger(__name__)

STATE_WORD = {
    "APPROVED": "✅ Active",
    "ACTIVE": "✅ Active",
    "PENDING": "⏳ Pending",
    "SUSPENDED": "⛔ Suspended",
    "BLOCKED": "⛔ Blocked",
    "REJECTED": "❌ Rejected",
    "REVOKED": "⛔ Revoked",
}

SCAN_TYPES = {
    "HOST_SCAN": ("🖥️ HOST SCAN", "🖥️ Host"),
    "DISCOVERY": ("🗂️ SUBDOMAIN DISCOVERY", "🗂️ Subdomains"),
    "PORT_SCAN": ("🔌 PORT SCAN", "🔌 Ports"),
    "SNI_SCAN": ("🔒 TLS SCAN", "🔒 TLS"),
    "WS_TEST": ("🔗 WEBSOCKET TEST", "🔗 WebSocket"),
}

REQUEST_CATEGORIES = [
    "GENERAL", "ACCESS", "SCANNING", "REPORT", "INVOICE", "PAYMENT",
    "TECHNICAL", "SECURITY", "ACCOUNT", "OTHER",
]
CATEGORY_ICON = {
    "GENERAL": "💬", "ACCESS": "🔐", "SCANNING": "🛰️", "REPORT": "📄",
    "INVOICE": "🧾", "PAYMENT": "💳", "TECHNICAL": "🛠️", "SECURITY": "🛡️",
    "ACCOUNT": "👤", "OTHER": "📦",
}
REQUEST_STATUS = {
    "PENDING": ("🟡", "Pending"),
    "RESOLVED": ("🟢", "Resolved"),
    "UNRESOLVED": ("🔴", "Unresolved"),
}


def _parse_root(raw):
    """Return (root domain or IP, normalised target) for grouping reports."""
    value = str(raw or "").strip()
    if not value:
        return "", ""
    candidate = value
    if "://" in candidate:
        try:
            parsed = urlparse(candidate)
            candidate = parsed.hostname or candidate
        except Exception:
            candidate = candidate.split("://", 1)[1]
    candidate = candidate.split("/", 1)[0].split("@")[-1]
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1:candidate.index("]")]
    elif candidate.count(":") == 1:
        candidate = candidate.split(":", 1)[0]
    had_scheme = "://" in value
    import ipaddress
    try:
        ipaddress.ip_address(candidate.strip("[]"))
        return candidate.strip("[]"), (value if had_scheme else candidate.strip("[]"))
    except ValueError:
        pass
    try:
        from discovery.subdomain_discovery.subdomain_discovery import (
            normalise_host, registrable_domain,
        )
        host = normalise_host(candidate) or candidate.lower()
        root = registrable_domain(host) or host
        target = value if had_scheme else host
        return root, target
    except Exception:
        return candidate.lower(), value


async def _user(tg_id):
    db = await get_db()
    return await db.fetchone("SELECT * FROM users WHERE telegram_id=?", (tg_id,))


def _user_name(row, fallback="DEIZZEN"):
    row = row or {}
    name = str(row.get("display_name") or "").strip()
    if not name:
        name = str(row.get("username") or "").strip()
    return name or fallback


async def _scan_rows(tg_id, since=None, until=None):
    db = await get_db()
    where = "user_telegram_id=?"
    params = [tg_id]
    if since:
        where += " AND created_at>=?"
        params.append(since)
    if until:
        where += " AND created_at<?"
        params.append(until)
    rows = await db.fetchall(
        "SELECT * FROM scan_jobs WHERE " + where + " ORDER BY id DESC LIMIT 500",
        tuple(params),
    )
    return rows


async def _image_rows(tg_id, since=None):
    db = await get_db()
    where = "user_telegram_id=?"
    params = [tg_id]
    if since:
        where += " AND created_at>=?"
        params.append(since)
    return await db.fetchall(
        "SELECT * FROM image_scans WHERE " + where + " ORDER BY id DESC LIMIT 300",
        tuple(params),
    )


# --- Main menus -------------------------------------------------------------

async def screen_user_menu(q, context, tg_id, admin_ctx=None):
    admin = False
    try:
        from security.auth import is_admin
        admin = await is_admin(tg_id)
    except Exception:
        admin = False
    buttons = [
        btn("👤 My Account", "v3:acct"),
        btn("🔔 Notifications", "v3:notif:all:1"),
        btn("📥 Import", "v3:import"),
        btn("🆘 Help & Contact", "v3:help"),
        btn("✉️ Send Request", "v3:req:new"),
        btn("🧾 My Invoices", "v3:inv:all:1"),
    ]
    if admin:
        buttons.append(btn("🛡️ Admin Panel", "v3:admin"))
    lines = [
        "🏠 MAIN MENU",
        "",
        "👋 %s" % safe_text(_user_name(await _user(tg_id))),
        "ℹ️ Choose a section below.",
    ]
    await show(q, "\n".join(lines), keyboard(buttons, menu="v3:menu"))


async def screen_account(q, context, tg_id):
    user = await _user(tg_id) or {}
    scans = await _scan_rows(tg_id)
    images = await _image_rows(tg_id)
    total = len(scans) + len(images)
    week_ago = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
    this_week = sum(1 for r in scans if str(r.get("created_at") or "") >= week_ago) + \
        sum(1 for r in images if str(r.get("created_at") or "") >= week_ago)
    state = STATE_WORD.get(str(user.get("state") or "").upper(), "⚪ Unknown")
    lines = [
        "👤 MY ACCOUNT",
        "👋 %s · %s" % (safe_text(_user_name(user)), state),
        "📊 %d scans · 🗓️ %d this week" % (total, this_week),
        "",
        "👉 Choose a view below.",
    ]
    buttons = [
        btn("🕘 Latest Scan", "v3:acct:latest"),
        btn("📅 Last 7 Days", "v3:acct:days:7:1"),
        btn("🗓️ Last 30 Days", "v3:acct:days:30:1"),
        btn("🗂️ All Reports", "v3:acct:reports:1"),
        btn("🪪 My Profile", "v3:acct:profile"),
        btn("⚙️ Settings", "v3:acct:settings"),
    ]
    await show(q, "\n".join(lines), keyboard(buttons))


def _all_items(scans, images):
    items = []
    for row in scans:
        items.append({
            "kind": str(row.get("scan_type") or "HOST_SCAN").upper(),
            "job_id": row.get("job_id"),
            "target": row.get("target") or "-",
            "status": str(row.get("status") or "UNKNOWN").upper(),
            "created_at": row.get("created_at") or "",
            "source": "scan",
        })
    for row in images:
        items.append({
            "kind": "IMAGE_SCAN",
            "job_id": row.get("image_scan_id"),
            "target": row.get("filename") or "image",
            "status": str(row.get("status") or "UNKNOWN").upper(),
            "created_at": row.get("created_at") or "",
            "source": "image",
        })
    items.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
    return items


def _status_mark(status):
    st = str(status or "").upper()
    if st in ("COMPLETED", "SUCCESS"):
        return "✅ Completed"
    if st == "PARTIAL":
        return "🟡 Partial"
    if st in ("RUNNING", "PENDING"):
        return "⏳ " + st.title()
    if st in ("FAILED", "ERROR"):
        return "❌ Failed"
    if st in ("CANCELLED", "CANCELED"):
        return "🛑 Cancelled"
    if st == "INTERRUPTED":
        return "⚠️ Interrupted"
    return "⚪ " + st.title()


def _type_title(kind):
    return SCAN_TYPES.get(str(kind or "").upper(), ("🔎 SCAN", "🔎 Scan"))


async def screen_latest_scan(q, context, tg_id):
    items = _all_items(await _scan_rows(tg_id), await _image_rows(tg_id))
    if not items:
        text, markup = empty_page(
            "No Scans Yet",
            "You have not run any scan on this account.",
            [btn("🛰️ Open Host Scanner", "user:host_scanner")],
        )
        await show(q, text, markup)
        return
    item = items[0]
    if item["source"] == "image":
        await answer(q)
        try:
            from bot.handlers.image_ops import handle_image_callback
            q.data = "image:open:%s" % item["job_id"]
            await handle_image_callback(q, context, tg_id, q.data)
        except Exception:
            text, markup = error_page(
                "Latest Scan", "The image scan card could not be opened.",
                "Open Image Scanner and choose the scan from the list.",
            )
            await show(q, text, markup)
        return
    await screen_scan_card(q, context, tg_id, item["job_id"])


async def screen_days(q, context, tg_id, days, page):
    days = 30 if int(days or 7) == 30 else 7
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    scans = await _scan_rows(tg_id, since=cutoff)
    images = [r for r in await _image_rows(tg_id, since=cutoff)]
    items = _all_items(scans, images)
    shown, page, pages, total = paginate(items, page)
    lines = [
        "📅 LAST %d DAYS" % days,
        "📊 %d scans" % total,
        "",
    ]
    buttons = []
    if not shown:
        lines += ["📭 No scans in this period.", "👉 Run a new scan or open All Reports."]
        buttons.append(btn("🛰️ Open Host Scanner", "user:host_scanner"))
        buttons.append(btn("🗂️ All Reports", "v3:acct:reports:1"))
    current_day = None
    for item in shown:
        label = day_label(item["created_at"])
        if label != current_day:
            lines.append("")
            lines.append("🗓️ " + label)
            current_day = label
        title = _type_title(item["kind"])[1]
        lines.append("- %s · %s · %s" % (title, item["target"], _status_mark(item["status"])))
        lines.append("  🕘 %s" % short_stamp(item["created_at"]))
        cb = ("v3:acct:card:%s" % item["job_id"] if item["source"] == "scan"
              else "image:open:%s" % item["job_id"])
        buttons.append(btn("%s %s" % (title.split(" ", 1)[0], str(item["target"])[:30]), cb))
    pager = pager_row("v3:acct:days:%d" % days, page, pages)
    await show(q, "\n".join(lines), keyboard(buttons, pager=pager))


def _root_rows(scans, images):
    """One row per root domain or IP, newest first, with scan counts."""
    groups = {}
    for row in scans:
        target = row.get("target") or ""
        root, _norm = _parse_root(target)
        if not root:
            continue
        group = groups.setdefault(root, {"root": root, "scans": [], "latest": ""})
        group["scans"].append(row)
        created = row.get("created_at") or ""
        if created > group["latest"]:
            group["latest"] = created
    rows = list(groups.values())
    rows.sort(key=lambda g: g["latest"], reverse=True)
    return rows


async def screen_reports(q, context, tg_id, page):
    scans = await _scan_rows(tg_id)
    roots = _root_rows(scans, [])
    shown, page, pages, total = paginate(roots, page)
    lines = [
        "🗂️ ALL REPORTS",
        "🌐 Websites & Hosts · 📊 %d" % total,
        "",
    ]
    buttons = [
        btn("🌐 Websites & Hosts", "v3:acct:reports:1"),
        btn("🖼️ Images", "v3:acct:images:1"),
        btn("🔎 Search", "v3:acct:search"),
    ]
    if not shown:
        lines += ["📭 No reports yet.", "👉 Run a scan to create your first report."]
        buttons.insert(0, btn("🛰️ Open Host Scanner", "user:host_scanner"))
    for group in shown:
        lines.append("🌐 %s" % group["root"])
        lines.append("📊 %d scans · 🕘 %s" % (len(group["scans"]), fmt_date(group["latest"])))
        buttons.append(btn("🌐 %s · 📊 %d" % (group["root"][:28], len(group["scans"])),
                           "v3:acct:t:%s" % encode(group["root"])))
    pager = pager_row("v3:acct:reports", page, pages)
    await show(q, "\n".join(lines), keyboard(buttons, pager=pager))


async def screen_images(q, context, tg_id, page):
    images = await _image_rows(tg_id)
    shown, page, pages, total = paginate(images, page)
    lines = ["🖼️ IMAGE SCANS", "📊 %d images" % total, ""]
    buttons = []
    if not shown:
        lines += ["📭 No image scans yet.", "👉 Upload a screenshot in Image Scanner."]
        buttons.append(btn("🖼️ Open Image Scanner", "user:image"))
    for row in shown:
        lines.append("- 📷 %s · %s" % (row.get("filename") or "image",
                                       _status_mark(row.get("status"))))
        lines.append("  🕘 %s" % short_stamp(row.get("created_at")))
        buttons.append(btn("🖼️ %s" % str(row.get("filename") or "image")[:30],
                           "image:open:%s" % row.get("image_scan_id")))
    pager = pager_row("v3:acct:images", page, pages)
    await show(q, "\n".join(lines), keyboard(buttons, pager=pager))


async def screen_search(q, context, tg_id, token="", page=1):
    if not token:
        lines = [
            "🔎 SEARCH REPORTS",
            "",
            "ℹ️ Send a host, target, report reference or status to search.",
            "👉 Type the search text as your next message.",
        ]
        await show(q, "\n".join(lines), keyboard(
            [btn("❌ Cancel Search", "v3:acct:reports:1")],
        ))
        return
    query = decode(token).strip().lower()
    items = _all_items(await _scan_rows(tg_id), await _image_rows(tg_id))
    matches = [
        item for item in items
        if query in " ".join(str(item.get(k) or "") for k in
                             ("target", "job_id", "kind", "status")).lower()
    ]
    shown, page, pages, total = paginate(matches, page)
    lines = ["🔎 SEARCH RESULTS", "🔤 Query: %s" % safe_text(query),
             "📊 %d matches" % total, ""]
    buttons = []
    if not shown:
        lines += ["📭 No reports match this search.", "👉 Try another search or open All Reports."]
        buttons.append(btn("🔎 Search Again", "v3:acct:search"))
        buttons.append(btn("🗂️ All Reports", "v3:acct:reports:1"))
    for item in shown:
        lines.append("- %s · %s · %s" % (_type_title(item["kind"])[1],
                                         item["target"], _status_mark(item["status"])))
        cb = ("v3:acct:card:%s" % item["job_id"] if item["source"] == "scan"
              else "image:open:%s" % item["job_id"])
        buttons.append(btn("%s %s" % (_type_title(item["kind"])[1].split(" ", 1)[0],
                                      str(item["target"])[:28]), cb))
    pager = pager_row("v3:acct:search:%s" % token, page, pages)
    await show(q, "\n".join(lines), keyboard(buttons, pager=pager))


async def screen_target(q, context, tg_id, root_enc, page=1):
    root = decode(root_enc)
    scans = [r for r in await _scan_rows(tg_id)
             if _parse_root(r.get("target"))[0] == root]
    if not scans:
        text, markup = error_page(
            "Reports Not Found", "No scans were found for this website.",
            "Open All Reports and choose a website from the list.",
        )
        await show(q, text, markup)
        return
    kinds = []
    for kind in ("HOST_SCAN", "DISCOVERY", "PORT_SCAN", "SNI_SCAN", "WS_TEST"):
        rows = [r for r in scans if str(r.get("scan_type") or "").upper() == kind]
        if rows:
            kinds.append((kind, rows))
    lines = ["🌐 %s" % root, "📊 %d scans" % len(scans), "",
             "👉 Choose a scan type below."]
    buttons = []
    for kind, rows in kinds:
        title = SCAN_TYPES[kind][1]
        buttons.append(btn("%s · 📊 %d" % (title, len(rows)),
                           "v3:acct:type:%s:%s:1" % (root_enc, kind)))
        lines.append("- %s · 📊 %d scans" % (title, len(rows)))
    await show(q, "\n".join(lines), keyboard(buttons))


async def screen_type_scans(q, context, tg_id, root_enc, kind, page=1):
    root = decode(root_enc)
    rows = [r for r in await _scan_rows(tg_id)
            if _parse_root(r.get("target"))[0] == root
            and str(r.get("scan_type") or "").upper() == kind]
    rows.sort(key=lambda r: str(r.get("created_at") or ""), reverse=True)
    if len(rows) == 1:
        await screen_scan_card(q, context, tg_id, rows[0]["job_id"])
        return
    shown, page, pages, total = paginate(rows, page)
    lines = ["%s" % SCAN_TYPES.get(kind, ("🔎 SCAN", "🔎 Scan"))[0],
             "🌐 %s · 📊 %d scans" % (root, total), ""]
    buttons = []
    if not shown:
        lines += ["📭 No scans of this type.", "👉 Run a new scan from the dashboard."]
    for row in shown:
        lines.append("- %s · %s" % (row.get("target"),
                                    _status_mark(row.get("status"))))
        lines.append("  🕘 %s · 🆔 %s" % (short_stamp(row.get("created_at")),
                                           row.get("job_id")))
        buttons.append(btn("📄 %s · %s" % (str(row.get("target"))[:22],
                                           short_stamp(row.get("created_at"))),
                           "v3:acct:card:%s" % row.get("job_id")))
    pager = pager_row("v3:acct:type:%s:%s" % (root_enc, kind), page, pages)
    await show(q, "\n".join(lines), keyboard(buttons, pager=pager))


async def _scan_details(job_id):
    db = await get_db()
    result = {}
    try:
        from bot.scan_cache import get_scan, load_scan
        cached = get_scan(job_id) or await load_scan(job_id)
        if cached and isinstance(cached.get("result"), dict):
            result = cached["result"]
    except Exception:
        result = {}
    host_row = await db.fetchone(
        "SELECT * FROM host_scan_results WHERE job_id=? ORDER BY id DESC LIMIT 1",
        (job_id,),
    ) or {}
    ip = (result.get("ip") or host_row.get("ip_address")
          or result.get("host_ip") or "-")
    http = result.get("http") or {}
    https = (http.get("https_status") if isinstance(http, dict) else None)
    if https is None:
        https = host_row.get("https_status")
    server = (http.get("server_header") if isinstance(http, dict) else None) \
        or host_row.get("server_header") or "-"
    return result, ip, https, server


async def screen_scan_card(q, context, tg_id, job_id):
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM scan_jobs WHERE job_id=? AND user_telegram_id=?",
        (job_id, tg_id),
    )
    if not row:
        text, markup = error_page(
            "Scan Not Found", "That scan does not exist or belongs to another account.",
            "Open All Reports and choose one of your own scans.",
        )
        await show(q, text, markup)
        return
    result, ip, https, server = await _scan_details(job_id)
    kind = str(row.get("scan_type") or "HOST_SCAN").upper()
    title = SCAN_TYPES.get(kind, ("📄 SCAN", "📄 Scan"))[0]
    target = result.get("target") or result.get("host") or row.get("target") or "-"
    status = str(row.get("status") or "").upper()
    stamp = fmt_datetime(row.get("finished_at") or row.get("created_at"))
    https_text = ("%s" % ("%s OK" % https if int(https or 0) and int(https) < 400
                          else ("%s" % https if https else "-")))
    lines = [
        title,
        "🌐 %s" % target,
        "%s · 📅 %s" % (_status_mark(status), stamp),
        "📡 IP: %s" % ip,
        "🔐 HTTPS: %s · 🧱 Server: %s" % (https_text, server),
        "",
        "🏷️ Reference: %s" % job_id,
    ]
    buttons = []
    if status in ("COMPLETED", "PARTIAL"):
        buttons += [
            btn("📕 PDF", "export:%s:pdf" % job_id),
            btn("📗 Excel", "export:%s:xlsx" % job_id),
            btn("📘 CSV", "export:%s:csv" % job_id),
            btn("🔁 Scan Again", "v3:acct:again:%s" % job_id),
        ]
    else:
        lines += ["ℹ️ Report downloads are available for completed or partial scans."]
        buttons.append(btn("🔁 Scan Again", "v3:acct:again:%s" % job_id))
    await show(q, "\n".join(lines), keyboard(buttons))


async def screen_scan_again(q, context, tg_id, job_id):
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM scan_jobs WHERE job_id=? AND user_telegram_id=?",
        (job_id, tg_id),
    )
    if not row:
        text, markup = error_page(
            "Scan Not Found", "That scan does not belong to this account.",
            "Open All Reports and choose one of your own scans.",
        )
        await show(q, text, markup)
        return
    target = str(row.get("target") or "").strip()
    kind = str(row.get("scan_type") or "HOST_SCAN").upper()
    if not target:
        text, markup = error_page(
            "Scan Again Unavailable", "This scan has no stored target.",
            "Open the scanner from the main menu and send the target again.",
        )
        await show(q, text, markup)
        return
    if kind == "HOST_SCAN":
        user_data = getattr(context, "user_data", None)
        if user_data is not None:
            user_data["scan_mode"] = "auto"
        lines = [
            "🖥️ HOST SCAN",
            "🔁 Scan Again",
            "🌐 %s" % target,
            "",
            "👉 Send the target as your next message to scan again.",
        ]
        await show(q, "\n".join(lines), keyboard(
            [btn("🖥️ Open Host Scanner", "user:host_scanner")],
        ))
        return
    if kind == "DISCOVERY":
        user_data = getattr(context, "user_data", None)
        if user_data is not None:
            user_data["discovery_mode"] = True
        lines = [
            "🗂️ SUBDOMAIN DISCOVERY",
            "🔁 Scan Again",
            "🌐 %s" % target,
            "",
            "👉 Send the domain as your next message to run discovery again.",
        ]
        await show(q, "\n".join(lines), keyboard(
            [btn("🔎 Open Subdomain Discovery", "user:discovery")],
        ))
        return
    lines = [
        "%s" % SCAN_TYPES.get(kind, ("🔎 SCAN", "🔎 Scan"))[0],
        "🔁 Scan Again",
        "🌐 %s" % target,
        "",
        "👉 Open the matching tool from the dashboard and send the target again.",
    ]
    await show(q, "\n".join(lines), keyboard(
        [btn("🏠 Open Dashboard", "v3:menu")],
    ))


async def screen_profile(q, context, tg_id):
    user = await _user(tg_id) or {}
    lines = [
        "🪪 MY PROFILE",
        "",
        "🏷️ Name: %s" % safe_text(_user_name(user, "-")),
        "👤 Username: %s" % ("@" + str(user.get("username")) if user.get("username") else "-"),
        "🆔 Telegram ID: %s" % (user.get("telegram_id") or tg_id),
        "📊 Status: %s" % STATE_WORD.get(str(user.get("state") or "").upper(), "⚪ Unknown"),
        "📅 Join date: %s" % fmt_date(user.get("created_at")),
        "🕘 Last activity: %s" % fmt_datetime(user.get("last_activity")),
    ]
    await show(q, "\n".join(lines), keyboard([], back="v3:acct"))


async def get_user_settings(tg_id):
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM user_settings WHERE user_telegram_id=?", (tg_id,),
    )
    if not row:
        return {"user_telegram_id": tg_id, "alerts_enabled": 1,
                "timezone": "UTC", "_exists": False}
    row = dict(row)
    row["_exists"] = True
    return row


async def screen_settings(q, context, tg_id):
    settings = await get_user_settings(tg_id)
    alerts_on = bool(settings.get("alerts_enabled", 1))
    tz = settings.get("timezone") or "UTC"
    lines = [
        "⚙️ SETTINGS",
        "",
        "🔔 Alerts: %s" % ("🟢 On" if alerts_on else "🔴 Off"),
        "🌍 Timezone: %s" % tz,
        "",
        "👉 Choose a setting to change below.",
    ]
    buttons = [
        btn("🔔 Alerts %s" % ("Off" if alerts_on else "On"), "v3:acct:alerts"),
        btn("🌍 Timezone", "v3:acct:tz"),
    ]
    await show(q, "\n".join(lines), keyboard(buttons, back="v3:acct"))


async def toggle_alerts(q, context, tg_id):
    db = await get_db()
    settings = await get_user_settings(tg_id)
    new_value = 0 if settings.get("alerts_enabled", 1) else 1
    if settings.get("_exists"):
        await db.execute(
            "UPDATE user_settings SET alerts_enabled=?, updated_at=? WHERE user_telegram_id=?",
            (new_value, now_iso(), tg_id),
        )
    else:
        await db.insert("user_settings", {
            "user_telegram_id": tg_id, "alerts_enabled": new_value,
            "timezone": settings.get("timezone") or "UTC", "updated_at": now_iso(),
        })
    await screen_settings(q, context, tg_id)


async def alerts_enabled(tg_id):
    settings = await get_user_settings(tg_id)
    return bool(settings.get("alerts_enabled", 1))


# --- Notifications ----------------------------------------------------------

NOTIF_FILTERS = {
    "unread": "🆕 Unread",
    "all": "🗃️ All",
    "scans": "🛰️ Scans",
    "requests": "✉️ Requests",
    "invoices": "🧾 Invoices",
}
SCAN_EVENTS = (
    "scan_completed", "scan_failed", "scan_cancelled", "discovery_completed",
    "discovery_started", "image_completed", "image_failed", "image_cancelled",
    "host_registered", "host_updated", "report_ready",
)
INVOICE_EVENTS = (
    "invoice_issued", "invoice_cancelled", "invoice_paid", "payment_recorded",
    "payment_proof_submitted", "payment_proof_approved", "payment_proof_rejected",
)


def _notif_matches(row, mode):
    event = str(row.get("event") or "")
    ref_type = str(row.get("ref_type") or "").lower()
    category = str(row.get("category") or "")
    if mode == "unread":
        return not row.get("read_at")
    if mode == "scans":
        return (ref_type in ("scan", "image", "host")
                or event in SCAN_EVENTS or category == centre.DISCOVERY_UPDATES)
    if mode == "requests":
        return (ref_type == "request" or category == centre.USER_REQUESTS
                or event.startswith("request_"))
    if mode == "invoices":
        return ref_type == "invoice" or event in INVOICE_EVENTS
    return True


def group_notifications(rows):
    """Group old per-host notifications and duplicates under one entry."""
    grouped = []
    index = {}
    for row in rows:
        event = str(row.get("event") or "")
        ref_id = str(row.get("ref_id") or "")
        if event in ("host_registered", "host_updated"):
            key = ("hosts", ref_id or "", "" if ref_id else str(row.get("subject") or ""))
        elif ref_id:
            key = (event, ref_id, "")
        else:
            key = (event, str(row.get("id")))
        if key in index:
            grouped[index[key]]["rows"].append(row)
            continue
        group = {"primary": row, "rows": [row], "count": 1}
        index[key] = len(grouped)
        grouped.append(group)
        if event in ("host_registered", "host_updated"):
            group["count"] = len(group["rows"])
    for group in grouped:
        group["count"] = len(group["rows"])
    return grouped


NOTIF_ICON = {
    "discovery_completed": "🗂️", "scan_completed": "🖥️", "scan_failed": "⚠️",
    "scan_cancelled": "🛑", "image_completed": "🖼️", "request_answered": "✉️",
    "request_received": "✉️", "invoice_issued": "🧾", "invoice_paid": "🟢",
    "payment_proof_submitted": "📤", "payment_proof_approved": "✅",
    "payment_proof_rejected": "❌", "host_registered": "🗂️",
}


async def _notif_rows(tg_id):
    db = await get_db()
    return await db.fetchall(
        "SELECT * FROM notifications WHERE owner_telegram_id=? "
        "AND (dismissed_at IS NULL OR dismissed_at='') ORDER BY id DESC LIMIT 500",
        (tg_id,),
    )


async def screen_notifications(q, context, tg_id, mode="all", page=1, admin_ctx=False):
    mode = mode if mode in NOTIF_FILTERS else "all"
    rows = [r for r in await _notif_rows(tg_id) if _notif_matches(r, mode)]
    groups = group_notifications(rows)
    shown, page, pages, total = paginate(groups, page)
    unread = sum(1 for r in await _notif_rows(tg_id) if not r.get("read_at"))
    menu = "v3:admin" if admin_ctx else "v3:menu"
    lines = [
        "🔔 NOTIFICATIONS",
        "🆕 %d unread" % unread,
        "",
        "🗂️ Filter: %s · 📊 %d entries" % (NOTIF_FILTERS[mode], total),
        "",
    ]
    buttons = [
        btn("🆕 Unread", "v3:notif:unread:1"),
        btn("🗃️ All", "v3:notif:all:1"),
        btn("🛰️ Scans", "v3:notif:scans:1"),
        btn("✉️ Requests", "v3:notif:requests:1"),
        btn("🧾 Invoices", "v3:notif:invoices:1"),
        btn("✅ Mark All Read", "v3:notif:readall"),
    ]
    if not shown:
        lines += ["📭 No notifications in this view.",
                  "👉 Choose another filter or mark all as read."]
    for group in shown:
        row = group["primary"]
        event = str(row.get("event") or "")
        icon = NOTIF_ICON.get(event, "🔔")
        mark = "🆕" if not row.get("read_at") else "📖"
        subject = str(row.get("subject") or event or "Update")
        detail = str(row.get("detail") or "").strip()
        extra = ""
        if group["count"] > 1:
            extra = " · 📊 %d items" % group["count"]
        lines.append("%s %s %s" % (mark, icon, subject))
        lines.append("🌐 %s · 🕘 %s%s" % (detail or "-", short_stamp(row.get("created_at")), extra))
        buttons.append(btn("%s %s · %s" % (mark, subject[:26], short_stamp(row.get("created_at"))),
                           "v3:notif:view:%s:%s:%d%s" % (
                               row.get("id"), mode, page, ":a" if admin_ctx else "")))
    pager = pager_row("v3:notif:%s" % mode, page, pages)
    await show(q, "\n".join(lines), keyboard(buttons, pager=pager, menu=menu))


def notification_ref_callback(row):
    ref_type = str(row.get("ref_type") or "").lower()
    ref_id = str(row.get("ref_id") or "")
    if not ref_id:
        return None
    if ref_type == "scan":
        event = str(row.get("event") or "")
        if event in ("discovery_completed", "discovery_started"):
            return "dscan:%s:menu" % ref_id
        return "scanview:%s:menu" % ref_id
    if ref_type in ("image", "image_scan"):
        return "image:open:%s" % ref_id
    if ref_type == "request":
        return "v3:req:view:%s" % ref_id
    if ref_type == "invoice":
        return "v3:inv:view:%s" % ref_id
    if ref_type == "host":
        return "v3:admin:reg:%s" % encode(ref_id)
    return None


async def screen_notification_detail(q, context, tg_id, notif_id, mode="all",
                                     page=1, admin_ctx=False):
    row = await centre.get(tg_id, notif_id)
    menu = "v3:admin" if admin_ctx else "v3:menu"
    if not row:
        text, markup = error_page(
            "Notification Not Found", "That notification does not belong to this account.",
            "Open Notifications and choose one of your own entries.", menu=menu,
        )
        await show(q, text, markup)
        return
    if not row.get("read_at"):
        row = await centre.mark_one(tg_id, notif_id) or row
    event = str(row.get("event") or "")
    icon = NOTIF_ICON.get(event, "🔔")
    try:
        page = int(page or 1)
    except (TypeError, ValueError):
        page = 1
    lines = [
        "🔔 NOTIFICATION",
        "",
        "%s %s" % (icon, str(row.get("subject") or event or "Update")),
        "🗂️ %s" % str(row.get("detail") or "No extra detail."),
        "🕘 %s" % fmt_datetime(row.get("created_at")),
        "📖 Read",
    ]
    buttons = []
    open_cb = notification_ref_callback(row)
    if open_cb:
        buttons.append(btn("📂 Open", open_cb))
    buttons.append(btn("🗑️ Dismiss",
                       "v3:notif:dismiss:%s:%s:%d%s" % (
                           notif_id, mode, page, ":a" if admin_ctx else "")))
    await show(q, "\n".join(lines), keyboard(buttons, menu=menu))


async def dismiss_notification(q, context, tg_id, notif_id, mode="all",
                               page=1, admin_ctx=False):
    db = await get_db()
    await db.execute(
        "UPDATE notifications SET dismissed_at=?, read_at=COALESCE(read_at, ?) "
        "WHERE id=? AND owner_telegram_id=?",
        (now_iso(), now_iso(), notif_id, tg_id),
    )
    await screen_notifications(q, context, tg_id, mode, page, admin_ctx)


async def mark_all_read(q, context, tg_id, mode="all", page=1, admin_ctx=False):
    await centre.mark_read(tg_id)
    await screen_notifications(q, context, tg_id, mode, page, admin_ctx)


# --- Import -----------------------------------------------------------------

def import_menu_kb():
    buttons = [
        btn("📄 Upload File", "v3:import:upload"),
        btn("📋 Paste List", "v3:import:paste"),
        btn("🕘 Past Imports", "v3:import:past:1"),
        btn("ℹ️ Format Help", "v3:import:help"),
    ]
    return keyboard(buttons)


async def screen_import(q, context, tg_id):
    lines = [
        "📥 IMPORT",
        "",
        "📄 Upload a .txt or .csv file, or paste hosts in chat.",
        "✅ You review a preview before anything is stored.",
        "🚀 Scans start only after you confirm.",
    ]
    await show(q, "\n".join(lines), import_menu_kb())


async def screen_import_upload(q, context, tg_id):
    user_data = getattr(context, "user_data", None)
    if user_data is not None:
        user_data["v3_flow"] = {"kind": "import_upload"}
    lines = [
        "📄 UPLOAD FILE",
        "",
        "ℹ️ Send a .txt or .csv file as a document now.",
        "👉 One host per line. Files up to 1000 KB and 500 rows.",
        "❌ Use Cancel to stop without importing.",
    ]
    await show(q, "\n".join(lines), keyboard(
        [btn("❌ Cancel", "v3:import")],
    ))


async def screen_import_paste(q, context, tg_id):
    user_data = getattr(context, "user_data", None)
    if user_data is not None:
        user_data["v3_flow"] = {"kind": "import_paste"}
    lines = [
        "📋 PASTE LIST",
        "",
        "ℹ️ Send the hosts as your next message, one per line.",
        "👉 Up to 500 values. Duplicates are skipped automatically.",
        "❌ Use Cancel to stop without importing.",
    ]
    await show(q, "\n".join(lines), keyboard(
        [btn("❌ Cancel", "v3:import")],
    ))


async def screen_import_help(q, context, tg_id):
    lines = [
        "ℹ️ FORMAT HELP",
        "",
        "📄 File types: .txt or .csv, UTF-8 or plain text.",
        "📋 Paste: one host per line in a chat message.",
        "🌐 Accepted: domains, hostnames, URLs and IP addresses.",
        "🔁 Duplicates inside the list are marked and skipped.",
        "❌ Doubled schemes such as https://a.comhttps://a.com are rejected.",
        "📊 Limits: 500 rows per import, 1000 KB per file.",
        "✅ Nothing is stored until you press Import on the preview.",
    ]
    await show(q, "\n".join(lines), keyboard([], back="v3:import"))


async def screen_import_preview(q, context, tg_id, preview):
    lines = [
        "📥 IMPORT PREVIEW",
        "",
        "✅ %d valid · 🔁 %d duplicates · ❌ %d invalid" % (
            preview.get("accepted_rows", 0), preview.get("duplicate_rows", 0),
            preview.get("rejected_rows", 0)),
        "📄 Source: %s" % (preview.get("filename") or "pasted text"),
        "",
    ]
    invalid = [i for i in preview.get("items") or [] if i.get("validation_status") == "REJECTED"]
    if invalid:
        lines.append("❌ Invalid lines:")
        for item in invalid[:10]:
            lines.append("- %s — %s" % (item.get("raw_value") or "-",
                                        item.get("validation_message") or "invalid"))
        if len(invalid) > 10:
            lines.append("  … and %d more invalid lines." % (len(invalid) - 10))
        lines.append("")
    if preview.get("reused"):
        lines.append("ℹ️ This exact list was already imported before.")
        lines.append("")
    lines.append("👉 Press ✅ Import to store it, or ❌ Cancel to stop.")
    buttons = [
        btn("✅ Import", "v3:import:confirm"),
        btn("❌ Cancel", "v3:import:cancel"),
    ]
    await show(q, "\n".join(lines), keyboard(buttons))


async def screen_import_result(q, context, tg_id, record):
    lines = [
        "✅ IMPORT COMPLETE",
        "",
        "🆔 Import: %s" % record.get("import_id"),
        "➕ Added: %d" % int(record.get("accepted_rows") or 0),
        "🔄 Updated: 0",
        "⏭️ Skipped: %d" % (int(record.get("duplicate_rows") or 0)
                              + int(record.get("rejected_rows") or 0)),
        "❌ Invalid: %d" % int(record.get("rejected_rows") or 0),
        "🔁 Duplicates: %d" % int(record.get("duplicate_rows") or 0),
    ]
    if record.get("reused"):
        lines.append("ℹ️ This exact file was already imported; no new rows were stored.")
    lines += ["", "👉 Scan the imported hosts or open Past Imports."]
    buttons = []
    if int(record.get("accepted_rows") or 0) > 0:
        buttons.append(btn("🚀 Scan These", "v3:import:scan:%s" % record.get("import_id")))
    buttons.append(btn("🕘 Past Imports", "v3:import:past:1"))
    await show(q, "\n".join(lines), keyboard(buttons, back="v3:import"))


async def screen_import_past(q, context, tg_id, page=1):
    from bot import importing
    rows, page, pages, total = await importing.history(tg_id, page, per_page=PER_PAGE)
    lines = [
        "🕘 PAST IMPORTS",
        "",
        "📊 %d imports · 📄 Page %d of %d" % (total, page, pages),
        "",
    ]
    buttons = []
    if not rows:
        lines += ["📭 No imports yet.", "👉 Upload a file or paste a list to start."]
        buttons.append(btn("📄 Upload File", "v3:import:upload"))
        buttons.append(btn("📋 Paste List", "v3:import:paste"))
    for row in rows:
        lines.append("- 📥 %s · %s · ✅ %d · ❌ %d" % (
            row.get("import_id"), row.get("module"),
            int(row.get("accepted_rows") or 0), int(row.get("rejected_rows") or 0)))
        lines.append("  🕘 %s · 📄 %s" % (short_stamp(row.get("created_at")),
                                          row.get("filename") or "-"))
        buttons.append(btn("📥 %s · ✅ %d" % (row.get("import_id"),
                                              int(row.get("accepted_rows") or 0)),
                           "v3:import:rec:%s" % row.get("import_id")))
    pager = pager_row("v3:import:past", page, pages)
    await show(q, "\n".join(lines), keyboard(buttons, pager=pager, back="v3:import"))


async def screen_import_record(q, context, tg_id, import_id):
    from bot import importing
    record = await importing.load_record(import_id, tg_id)
    if not record:
        text, markup = error_page(
            "Import Not Found", "That import does not belong to this account.",
            "Open Past Imports and choose one of your own imports.",
        )
        await show(q, text, markup)
        return
    await screen_import_result(q, context, tg_id, record)


async def scan_imported(q, context, tg_id, import_id):
    from bot import importing
    targets, record = await importing.accepted_targets(import_id, tg_id)
    if not record:
        text, markup = error_page(
            "Import Not Found", "That import does not belong to this account.",
            "Open Past Imports and choose one of your own imports.",
        )
        await show(q, text, markup)
        return
    if not targets:
        text, markup = empty_page(
            "No Valid Targets", "This import has no valid hosts to scan.",
            [btn("🕘 Past Imports", "v3:import:past:1"),
             btn("📥 Import", "v3:import")],
        )
        await show(q, text, markup)
        return
    await importing.mark_used(import_id, tg_id)
    lines = [
        "🚀 SCAN IMPORTED HOSTS",
        "",
        "📊 Queued targets: %d" % len(targets),
        "💡 The scan starts now for: %s" % ", ".join(targets[:5]),
    ]
    await show(q, "\n".join(lines), keyboard(
        [btn("🕘 Past Imports", "v3:import:past:1")],
        back="v3:import",
    ))
    try:
        from bot.handlers.commands import scan_targets
        fake = type("V3Update", (), {
            "effective_user": q.from_user,
            "effective_message": q.message,
            "message": q.message,
        })()
        await scan_targets(fake, context, targets)
    except Exception:
        logger.exception("v3 import scan start failed")


# --- Help & Contact ---------------------------------------------------------

async def screen_help(q, context, tg_id):
    line = "🆘 HELP & CONTACT\n\n👉 Choose a topic below."
    buttons = [
        btn("⌨️ Commands", "v3:help:commands"),
        btn("📖 How to Scan", "v3:help:scan"),
        btn("❓ Common Problems", "v3:help:problems"),
        btn("💬 WhatsApp", "v3:help:whatsapp"),
        btn("✈️ Telegram", "v3:help:telegram"),
        btn("📞 Phone Number", "v3:help:phone"),
        btn("🐞 Report a Problem", "v3:help:report"),
    ]
    await show(q, line, keyboard(buttons))


USER_COMMANDS = [
    ("🏠 Start", "/start"),
    ("🛰️ Host scanner", "/scan <target>"),
    ("🚪 Ports and services", "/ports <host> [ports]"),
    ("🖼️ Image Scanner", "/image · or send a screenshot"),
    ("🔌 WebSocket test", "/ws <wss://endpoint>"),
    ("🗂️ Subdomain discovery", "/discover <domain>"),
    ("📥 Import", "/import"),
    ("🕘 Scan history", "/history"),
    ("📄 Reports", "/reports"),
    ("👤 Account", "/account"),
    ("🔔 Notifications", "/notifications"),
    ("🆘 Help and commands", "/help"),
]

OWNER_COMMANDS = [
    ("📊 Daily report preview", "/previewdaily (owner)"),
]

ADMIN_COMMANDS = [
    ("🛡️ Admin panel", "/admin (admin)"),
    ("🧠 Investigation engines", "/engines (admin)"),
    ("⚡ HTTP benchmark", "/benchmark <target> [requests] (admin)"),
    ("✅ Approve user", "/approve <user_id> (admin)"),
    ("❌ Reject user", "/reject <user_id> (admin)"),
    ("⛔ Block user", "/block <user_id> (admin)"),
    ("⏸️ Suspend user", "/suspend <user_id> (admin)"),
    ("♻️ Restore user", "/restore <user_id> (admin)"),
    ("💾 Backup", "/backup (admin)"),
    ("👑 Appoint admin", "/appoint_admin <user_id> (admin)"),
    ("🗑️ Remove admin", "/remove_admin <user_id> (admin)"),
    ("🔒 Lockdown", "/lockdown (admin)"),
    ("🔓 Unlock", "/unlock (admin)"),
    ("🛠️ Recover", "/recover (admin)"),
    ("💳 Payment instructions", "/setpaymentinfo <details> (admin)"),
]


def command_entries(tg_id, is_admin_flag=False):
    """Commands visible to this account: user, owner and admin only."""
    entries = list(USER_COMMANDS)
    try:
        from security.auth import is_primary_owner
        owner = is_primary_owner(tg_id)
    except Exception:
        owner = False
    if owner:
        entries.extend(OWNER_COMMANDS)
    if is_admin_flag or owner:
        entries.extend(ADMIN_COMMANDS)
    return entries


async def screen_help_commands(q, context, tg_id):
    admin = False
    try:
        from security.auth import is_admin
        admin = await is_admin(tg_id)
    except Exception:
        admin = False
    entries = command_entries(tg_id, admin)
    lines = [
        "⌨️ COMMANDS",
        "",
        "👉 Use these commands in the chat.",
        "ℹ️ Every tool is also a button in the menu.",
        "",
    ]
    for label, command in entries:
        lines.append("%s — %s" % (label, command))
    await show(q, "\n".join(lines), keyboard([], back="v3:help"))


async def screen_help_scan(q, context, tg_id):
    lines = [
        "📖 HOW TO SCAN",
        "",
        "1️⃣ Open Host Scanner from the main menu.",
        "2️⃣ Choose Automatic Scan, Custom Scan or Bulk Scan.",
        "3️⃣ Send a domain, hostname, URL or IP address.",
        "4️⃣ Wait for the scan card and open the report.",
        "5️⃣ Download PDF, Excel or CSV from the scan card.",
        "🖼️ Send a screenshot to scan hosts found in an image.",
    ]
    await show(q, "\n".join(lines), keyboard([], back="v3:help"))


PROBLEM_STEPS = {
    "scan": ("🖥️ Scan Failed", [
        "1️⃣ Check that the target is a domain, URL or IP address.",
        "2️⃣ Remove spaces or schemes you typed twice.",
        "3️⃣ Wait a minute and run the scan again.",
        "4️⃣ If it still fails, send a request with the report reference.",
    ]),
    "image": ("🖼️ Image Not Read", [
        "1️⃣ Send a clear screenshot as a photo or image file.",
        "2️⃣ Crop the screenshot so the text is large.",
        "3️⃣ Use a PNG or JPG file under the size limit.",
        "4️⃣ If no host is found, type the host and scan it directly.",
    ]),
    "download": ("⬇️ Download", [
        "1️⃣ Open the scan card from My Account → All Reports.",
        "2️⃣ Downloads are available only for completed or partial scans.",
        "3️⃣ Tap PDF, Excel or CSV again.",
        "4️⃣ If the file does not arrive, send a request with the scan reference.",
    ]),
    "access": ("🔒 Access", [
        "1️⃣ Check your account status in My Account → My Profile.",
        "2️⃣ Pending accounts wait for administrator approval.",
        "3️⃣ Blocked accounts must contact the administrator.",
        "4️⃣ Send a request if your access does not work.",
    ]),
}


async def screen_help_problems(q, context, tg_id):
    lines = [
        "❓ COMMON PROBLEMS",
        "",
        "👉 Choose the problem you see below.",
    ]
    buttons = [
        btn("🖥️ Scan failed", "v3:help:problem:scan"),
        btn("🖼️ Image not read", "v3:help:problem:image"),
        btn("⬇️ Download", "v3:help:problem:download"),
        btn("🔒 Access", "v3:help:problem:access"),
    ]
    await show(q, "\n".join(lines), keyboard(buttons, back="v3:help"))


async def screen_help_problem(q, context, tg_id, topic):
    title, steps = PROBLEM_STEPS.get(topic, ("❓ Problem", ["1️⃣ Try again from the main menu."]))
    lines = [title, "", *steps, "", "👉 Still need help? Send a request to the team."]
    await show(q, "\n".join(lines), keyboard(
        [btn("✉️ Still Need Help", "v3:req:new")],
        back="v3:help:problems",
    ))


async def screen_help_contact(q, context, tg_id, channel):
    from config.settings import Config
    from bot.handlers.requests import resolve_admin_contact, configured_contact_username
    if channel == "phone":
        phone = str(getattr(Config, "CONTACT_PHONE", "") or "").strip()
        lines = ["📞 PHONE NUMBER", ""]
        if phone:
            lines.append("☎️ %s" % phone)
            lines.append("💬 Call or message the number above.")
        else:
            lines += ["❗ No phone number is configured.",
                      "👉 Use Telegram or send a request instead."]
        lines += ["", "ℹ️ The number is shown as text only."]
        await show(q, "\n".join(lines), keyboard([], back="v3:help"))
        return
    contact = await resolve_admin_contact()
    username = configured_contact_username() or contact.get("username")
    if channel == "whatsapp":
        raw_number = str(getattr(Config, "CONTACT_WHATSAPP", "") or "").strip()
        digits = "".join(ch for ch in raw_number if ch.isdigit())
        international = digits
        if digits.startswith("0") and len(digits) >= 10:
            international = "254" + digits[1:]
        wa_username = str(getattr(Config, "CONTACT_WHATSAPP_USERNAME", "") or "").strip()
        lines = ["💬 WHATSAPP", ""]
        from telegram import InlineKeyboardButton
        buttons = []
        if international:
            lines.append("📱 WhatsApp: +%s" % international)
            if wa_username:
                lines.append("👤 Handle: %s" % wa_username)
            buttons.append(InlineKeyboardButton("💬 Open WhatsApp",
                                                url="https://wa.me/%s" % international))
        elif wa_username:
            lines.append("👤 Handle: %s" % wa_username)
            lines.append("❗ No WhatsApp phone number is configured.")
            lines.append("👉 Use Telegram or send a request instead.")
        else:
            lines += ["❗ No WhatsApp number is configured.",
                      "👉 Use Telegram or send a request instead."]
        markup = keyboard(buttons, back="v3:help")
        await show(q, "\n".join(lines), markup)
        return
    from telegram import InlineKeyboardButton
    lines = ["✈️ TELEGRAM", ""]
    buttons = []
    if username:
        lines.append("✈️ Telegram: @%s" % str(username).lstrip("@"))
        buttons.append(InlineKeyboardButton("✈️ Open Telegram",
                                            url="https://t.me/%s" % str(username).lstrip("@")))
    else:
        lines += ["❗ No public Telegram username is configured.",
                  "👉 Send a request and the team will reply in this chat."]
    await show(q, "\n".join(lines), keyboard(buttons, back="v3:help"))


# --- Send Request -----------------------------------------------------------

def _request_icon(category):
    return CATEGORY_ICON.get(str(category or "").upper(), "📝")


def _request_card(row):
    status = str(row.get("status") or "PENDING").upper()
    mark, word = REQUEST_STATUS.get(status, ("⚪", status.title()))
    return [
        "🎫 %s" % row.get("request_id"),
        "%s %s · %s %s" % (_request_icon(row.get("category")),
                           row.get("category"), mark, word),
        "📝 %s" % (row.get("subject") or "-"),
        "📅 %s" % fmt_date(row.get("created_at")),
    ]


async def screen_requests(q, context, tg_id, mode="open", page=1):
    from bot.handlers.requests import list_user_requests
    rows, p, pages, total = await list_user_requests(tg_id, page, per_page=PER_PAGE)
    # list_user_requests paginates only ALL; load all for filters safely.
    db = await get_db()
    all_rows = await db.fetchall(
        "SELECT * FROM user_requests WHERE user_telegram_id=? ORDER BY id DESC LIMIT 500",
        (tg_id,),
    )
    if mode == "open":
        filtered = [r for r in all_rows if str(r.get("status") or "").upper() in ("PENDING", "UNRESOLVED")]
    elif mode == "resolved":
        filtered = [r for r in all_rows if str(r.get("status") or "").upper() == "RESOLVED"]
    else:
        mode = "all"
        filtered = all_rows
    shown, page, pages, total = paginate(filtered, page)
    titles = {"open": "🟡 OPEN REQUESTS", "resolved": "🟢 RESOLVED REQUESTS", "all": "🗃️ ALL REQUESTS"}
    lines = [titles[mode], "📊 %d requests" % total, ""]
    buttons = [
        btn("➕ New Request", "v3:req:new"),
        btn("🟡 Open", "v3:req:open:1"),
        btn("🟢 Resolved", "v3:req:resolved:1"),
        btn("🗃️ All", "v3:req:all:1"),
    ]
    if not shown:
        lines += ["📭 No requests in this view.",
                  "👉 Tap ➕ New Request to send one to the team."]
        buttons.insert(0, btn("➕ New Request", "v3:req:new"))
    for row in shown:
        lines.extend(_request_card(row))
        lines.append("")
        status = str(row.get("status") or "PENDING").upper()
        mark = REQUEST_STATUS.get(status, ("⚪", status.title()))[0]
        buttons.append(btn("🎫 %s · %s %s" % (row.get("request_id"), mark, status.title()),
                           "v3:req:view:%s" % row.get("request_id")))
    pager = pager_row("v3:req:%s" % mode, page, pages)
    await show(q, "\n".join(lines), keyboard(buttons, pager=pager))


async def screen_request_detail(q, context, tg_id, request_id):
    from bot.handlers.requests import get_request
    row = await get_request(request_id, tg_id)
    if not row:
        text, markup = error_page(
            "Request Not Found", "That request does not belong to this account.",
            "Open Send Request and choose one of your own requests.",
        )
        await show(q, text, markup)
        return
    lines = _request_card(row)
    lines += [
        "",
        "📄 Description: %s" % (row.get("description") or "-"),
        "🔗 Reference: %s" % (row.get("reference") or "-"),
        "",
        "💬 Admin reply: %s" % (row.get("response") or "No reply yet."),
    ]
    await show(q, "\n".join(lines), keyboard([], menu="v3:menu"))


async def start_request_flow(q, context, tg_id, category=None, reference=None):
    user_data = getattr(context, "user_data", None)
    if user_data is None:
        user_data = {}
    if category and str(category).upper() in REQUEST_CATEGORIES:
        category = str(category).upper()
        user_data["v3_flow"] = {
            "kind": "req", "step": "subject", "category": category,
            "reference": reference or None,
        }
        lines = [
            "✉️ NEW REQUEST",
            "",
            "1️⃣ Category: %s %s" % (_request_icon(category), category),
            "2️⃣ Subject",
            "",
            "👉 Type a short subject as your next message.",
        ]
        await show(q, "\n".join(lines), keyboard(
            [btn("❌ Cancel", "v3:req:cancel")],
            menu="v3:menu",
        ))
        return
    user_data["v3_flow"] = {"kind": "req", "step": "category",
                            "reference": reference or None}
    lines = [
        "✉️ NEW REQUEST",
        "",
        "1️⃣ Pick a category",
        "👉 Choose one of the categories below.",
    ]
    if reference:
        lines.insert(3, "🔗 Reference: %s" % reference)
    buttons = [btn("%s %s" % (CATEGORY_ICON[c], c.title()), "v3:req:cat:%s" % c)
               for c in REQUEST_CATEGORIES]
    await show(q, "\n".join(lines), keyboard(buttons))


async def cancel_request_flow(q, context, tg_id):
    user_data = getattr(context, "user_data", None)
    if user_data is not None:
        user_data.pop("v3_flow", None)
    lines = ["❌ REQUEST CANCELLED", "", "ℹ️ Nothing was sent.",
             "👉 Open Send Request to start again."]
    await show(q, "\n".join(lines), keyboard(
        [btn("✉️ Send Request", "v3:req:new")],
    ))


async def screen_request_preview(q, context, tg_id, data):
    lines = [
        "✉️ REQUEST PREVIEW",
        "",
        "1️⃣ Category: %s %s" % (_request_icon(data.get("category")), data.get("category")),
        "2️⃣ Subject: %s" % data.get("subject"),
        "3️⃣ Description: %s" % data.get("description"),
        "4️⃣ Reference: %s" % (data.get("reference") or "-"),
        "",
        "👉 Press ✅ Send to submit, ✏️ Edit to change it, or ❌ Cancel.",
    ]
    buttons = [
        btn("✅ Send", "v3:req:send"),
        btn("✏️ Edit", "v3:req:edit"),
        btn("❌ Cancel", "v3:req:cancel"),
    ]
    await show(q, "\n".join(lines), keyboard(buttons))


# --- Invoices ---------------------------------------------------------------

def invoice_card(row):
    status = str(row.get("status") or "").upper()
    mark = {"UNPAID": "🟡", "PARTIALLY_PAID": "🟠", "PAID": "🟢",
            "OVERDUE": "⏰", "CANCELLED": "🛑"}.get(status, "⚪")
    word = inv.STATUS_LABELS.get(status, status.title())
    currency = row.get("currency") or ""
    total = "%.2f" % float(row.get("total") or 0)
    due = fmt_date(row.get("due_date"))
    return [
        "🧾 %s" % (row.get("invoice_number") or row.get("invoice_id")),
        "💵 %s %s · %s %s" % (currency, total, mark, word),
        "📅 Due %s" % due,
    ]


async def _user_invoice_rows(tg_id):
    db = await get_db()
    rows = await db.fetchall(
        "SELECT * FROM invoices WHERE customer_telegram_id=? AND issued_at IS NOT NULL "
        "ORDER BY issued_at DESC, id DESC LIMIT 500",
        (tg_id,),
    )
    for row in rows:
        row["status"] = inv.derive_status(
            row.get("status"), row.get("amount_paid", 0),
            row.get("total", 0), row.get("balance", 0), row.get("due_date"),
        )
    return rows


async def screen_invoices(q, context, tg_id, mode="all", page=1):
    rows = await _user_invoice_rows(tg_id)
    if mode == "unpaid":
        filtered = [r for r in rows if r.get("status") in (inv.UNPAID, inv.PARTIALLY_PAID)]
    elif mode == "paid":
        filtered = [r for r in rows if r.get("status") == inv.PAID]
    elif mode == "overdue":
        filtered = [r for r in rows if r.get("status") == inv.OVERDUE]
    else:
        mode = "all"
        filtered = rows
    shown, page, pages, total = paginate(filtered, page)
    titles = {"unpaid": "🟡 UNPAID INVOICES", "paid": "🟢 PAID INVOICES",
              "overdue": "⏰ OVERDUE INVOICES", "all": "🗃️ ALL INVOICES"}
    lines = [titles[mode], "📊 %d invoices" % total, ""]
    buttons = [
        btn("🟡 Unpaid", "v3:inv:unpaid:1"),
        btn("🟢 Paid", "v3:inv:paid:1"),
        btn("⏰ Overdue", "v3:inv:overdue:1"),
        btn("🗃️ All", "v3:inv:all:1"),
    ]
    if not shown:
        lines += ["📭 No invoices in this view.",
                  "👉 No action is needed now. New invoices appear here."]
        buttons.append(btn("🔄 Refresh", "v3:inv:%s:1" % mode))
    for row in shown:
        lines.extend(invoice_card(row))
        lines.append("")
        buttons.append(btn("🧾 %s · %s %s" % (
            row.get("invoice_number") or row.get("invoice_id"),
            row.get("currency") or "", "%.2f" % float(row.get("total") or 0)),
            "v3:inv:view:%s" % row.get("invoice_id")))
    pager = pager_row("v3:inv:%s" % mode, page, pages)
    await show(q, "\n".join(lines), keyboard(buttons, pager=pager))


async def screen_invoice_detail(q, context, tg_id, invoice_id, page=1, mode="all"):
    invoice = await inv.get_invoice_for_user(invoice_id, tg_id)
    if not invoice:
        text, markup = error_page(
            "Invoice Not Found", "That invoice does not belong to this account or is not issued.",
            "Open My Invoices and choose one of your own invoices.",
        )
        await show(q, text, markup)
        return
    currency = invoice.get("currency") or ""
    status = str(invoice.get("status") or "").upper()
    mark = {"UNPAID": "🟡", "PARTIALLY_PAID": "🟠", "PAID": "🟢",
            "OVERDUE": "⏰", "CANCELLED": "🛑"}.get(status, "⚪")
    lines = [
        "🧾 %s" % (invoice.get("invoice_number") or invoice.get("invoice_id")),
        "💵 %s %.2f · %s %s" % (currency, float(invoice.get("total") or 0), mark,
                                inv.STATUS_LABELS.get(status, status.title())),
        "📅 Due %s" % fmt_date(invoice.get("due_date")),
        "",
        "📋 Items:",
    ]
    for item in invoice.get("items") or []:
        lines.append("- %s · x%s · %s %.2f" % (
            item.get("description"), item.get("quantity"), currency,
            float(item.get("line_total") or 0)))
    lines += [
        "",
        "💰 Subtotal: %s %.2f" % (currency, float(invoice.get("subtotal") or 0)),
        "🏷️ Discount: %s %.2f" % (currency, float(invoice.get("discount_amount") or 0)),
        "🧮 Tax: %s %.2f" % (currency, float(invoice.get("tax_amount") or 0)),
        "💵 Total: %s %.2f" % (currency, float(invoice.get("total") or 0)),
        "✅ Paid: %s %.2f" % (currency, float(invoice.get("amount_paid") or 0)),
        "⏳ Balance: %s %.2f" % (currency, float(invoice.get("balance") or 0)),
        "📊 Status: %s %s" % (mark, inv.STATUS_LABELS.get(status, status.title())),
    ]
    payments = invoice.get("payments") or []
    proofs = [p for p in payments if str(p.get("status") or "") == inv.PENDING_REVIEW]
    if proofs:
        lines += ["", "⏳ Payment proof under review: %d" % len(proofs)]
    buttons = [
        btn("📕 Download PDF", "v3:inv:pdf:%s" % invoice_id),
        btn("📤 Send Payment Proof", "v3:inv:proof:%s" % invoice_id),
        btn("💳 How to Pay", "v3:inv:howto:%s" % invoice_id),
        btn("❓ Ask About This", "v3:inv:ask:%s" % invoice_id),
    ]
    await show(q, "\n".join(lines), keyboard(buttons, back="v3:inv:%s:%d" % (mode, page)))


async def send_invoice_pdf(q, context, tg_id, invoice_id):
    invoice = await inv.get_invoice_for_user(invoice_id, tg_id)
    if not invoice:
        text, markup = error_page(
            "Invoice Not Found", "That invoice does not belong to this account.",
            "Open My Invoices and choose one of your own invoices.",
        )
        await show(q, text, markup)
        return
    from bot.ui.delivery import send_document_with_controls
    from bot.menu_v3.common import keyboard as _kb, btn as _btn
    try:
        pdf = await inv.build_invoice_pdf(invoice)
        filename = "%s.pdf" % (invoice.get("invoice_number") or invoice.get("invoice_id"))
        await send_document_with_controls(
            q.message, pdf, filename,
            controls=_kb([_btn("🧾 Back to Invoice", "v3:inv:view:%s" % invoice_id)]),
            info_text="📕 INVOICE PDF\n🧾 %s" % filename,
        )
    except Exception:
        logger.exception("invoice pdf failed")
        text, markup = error_page(
            "Download Failed", "The invoice PDF could not be prepared.",
            "Try again, or send a request with the invoice number.",
            back="v3:inv:view:%s" % invoice_id,
        )
        await show(q, text, markup)


async def screen_invoice_howto(q, context, tg_id, invoice_id):
    invoice = await inv.get_invoice_for_user(invoice_id, tg_id)
    if not invoice:
        text, markup = error_page(
            "Invoice Not Found", "That invoice does not belong to this account.",
            "Open My Invoices and choose one of your own invoices.",
        )
        await show(q, text, markup)
        return
    db = await get_db()
    row = await db.fetchone(
        "SELECT value FROM system_settings WHERE key='payment_instructions'")
    configured = str((row or {}).get("value") or "").strip()
    lines = [
        "💳 HOW TO PAY",
        "🧾 %s" % (invoice.get("invoice_number") or invoice.get("invoice_id")),
        "💵 Amount due: %s %.2f" % (invoice.get("currency") or "",
                                    float(invoice.get("balance") or 0)),
        "",
    ]
    if configured:
        lines += ["📌 Payment instructions:", configured, ""]
    else:
        lines += ["❗ No payment instructions have been configured by the administrator.",
                  "👉 Use ❓ Ask About This to request payment details.", ""]
    lines += ["ℹ️ Use the invoice number as the payment reference.",
              "ℹ️ Sending payment proof does not mark the invoice paid. An administrator must approve it."]
    buttons = []
    if float(invoice.get("balance") or 0) > 0.004 and str(invoice.get("status")) != inv.CANCELLED:
        buttons.append(btn("📤 Send Payment Proof", "v3:inv:proof:%s" % invoice_id))
    buttons.append(btn("🧾 Back to Invoice", "v3:inv:view:%s" % invoice_id))
    await show(q, "\n".join(lines), keyboard(buttons))


async def screen_alerts_screen(q, context, tg_id):
    lines = [
        "🔔 ALERTS",
        "",
        "🗃️ All alerts are available here. Choose a filter.",
    ]
    await screen_notifications(q, context, tg_id, "all", 1)
