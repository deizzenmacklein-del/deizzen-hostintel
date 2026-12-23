"""Registry views: audited host list and one host with linked scan evidence.

The registry records one normalised row per host, links every scan that
observed it, and keeps change history.  This module renders the admin list
(number, host, IP, server, HTTP/HTTPS, subdomains, classification, last scan)
with search, filters, sort and pagination, plus one host detail page with DNS,
TLS, open ports, subdomains, linked scans and change history.
"""
from urllib.parse import quote, unquote

from bot.ui.emoji import get as _emoji_get
import json
import logging

from telegram import InlineKeyboardButton, Update
from telegram.ext import ContextTypes

from bot.handlers.callbacks import admin_page, page_message, say
from bot.keyboards.admin_kb import back_to_admin_menu
from bot.keyboards import layout
from bot.keyboards.user_kb import BACK, BACK_SUBMENU, BACK_SECTION, MAIN_DASHBOARD, back_row
from bot.ui import design
from database.db import get_db
from registry.registry import get_registry_entry, get_registry_page
from security.auth import has_permission, is_admin

logger = logging.getLogger(__name__)

PER_PAGE = 8
REQUIRED_PERMISSION = "scan_management"
PREFIX = "admin:registry"
SORTS = (("number", "Number"), ("host", "Host"), ("status", "Status"),
         ("classification", "Classification"), ("last_scan", "Last scan"))


async def _denied(q, text="Administrator access is required."):
    await page_message(
        q, "Unauthorized", [design.warning(text)],
        markup=back_to_admin_menu(), emoji=design.GLYPH["denied"],
    )


def _number_from(data):
    last = str(data or "").rsplit(":", 1)[-1]
    try:
        return int(last)
    except (TypeError, ValueError):
        return None


def _filters(data=""):
    page, status, query, sort, classification = 1, None, None, "number", None
    tail = str(data or "").split(PREFIX, 1)[-1].strip(":")
    parts = [part for part in tail.split(":") if part]
    for index, part in enumerate(parts):
        if part == "page" and index + 1 < len(parts) and parts[index + 1].isdigit():
            page = max(1, int(parts[index + 1]))
        elif part.startswith("q="):
            query = unquote(part.split("=", 1)[1])
        elif part.startswith("status="):
            status = part.split("=", 1)[1]
        elif part.startswith("sort="):
            sort = part.split("=", 1)[1]
        elif part.startswith("class="):
            classification = part.split("=", 1)[1]
        elif part == "filter" and index + 2 < len(parts):
            key, value = parts[index + 1], parts[index + 2]
            if key == "status":
                status = value
            elif key == "class":
                classification = value
            elif key == "sort":
                sort = value
    return {
        "page": page, "status": status, "query": query, "sort": sort,
        "classification": classification,
    }


def _callback(page=1, status=None, query=None, sort="number", classification=None):
    parts = [PREFIX, "page", str(max(1, int(page or 1)))]
    if sort and sort != "number":
        parts.append("sort=%s" % sort)
    if status:
        parts.append("status=%s" % status)
    if classification:
        parts.append("class=%s" % classification)
    if query:
        parts.append("q=%s" % quote(str(query), safe=""))
    return ":".join(parts)


async def registry_router(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Route the admin registry pages: list, filters, search, and one host."""
    q = update.callback_query
    if q is None:
        return
    data = q.data or ""
    if not data.startswith(PREFIX):
        return
    tg_id = q.from_user.id
    await q.answer()
    if not await is_admin(tg_id):
        await _denied(q)
        return
    if not await has_permission(tg_id, REQUIRED_PERMISSION):
        await _denied(q, "This account lacks the required permission.")
        return
    from bot.handlers.callbacks import _apply_navigation
    if context is not None and getattr(context, "user_data", None) is not None:
        _apply_navigation(data, context.user_data)
    if data.startswith(PREFIX + ":host:"):
        await registry_host_page(q, _number_from(data))
        return
    if data == PREFIX + ":search":
        if context is not None and getattr(context, "user_data", None) is not None:
            context.user_data["registry_search_mode"] = True
        await page_message(
            q, "Search Registry",
            [design.note("Send a host name or IP address to search the registry.")],
            markup=back_to_admin_menu(),
        )
        return
    if data == PREFIX + ":clear":
        if context is not None and getattr(context, "user_data", None) is not None:
            context.user_data.pop("registry_search_mode", None)
        await registry_list_page(q, 1)
        return
    if data.startswith(PREFIX + ":filter:status:"):
        await registry_list_page(q, 1, status=data.rsplit(":", 1)[-1])
        return
    if data.startswith(PREFIX + ":sort:"):
        await registry_list_page(q, 1, sort=data.rsplit(":", 1)[-1])
        return
    filters = _filters(data)
    await registry_list_page(q, **filters)


async def get_registry_detail(registry_number, history_limit=10):
    """One registry entry with history and its linked scans, newest first."""
    entry = await get_registry_entry(registry_number=registry_number)
    if not entry:
        return None
    db = await get_db()
    history = await db.fetchall(
        "SELECT change_type, field_name, old_value, new_value, changed_at "
        "FROM registry_history WHERE registry_number=? ORDER BY id DESC LIMIT ?",
        (registry_number, history_limit),
    )
    links = await db.fetchall(
        "SELECT l.scan_job_id, l.scan_type, l.target, l.created_at, "
        "j.status, j.result_json FROM registry_scan_links l "
        "LEFT JOIN scan_jobs j ON j.job_id=l.scan_job_id "
        "WHERE l.registry_number=? ORDER BY l.id DESC LIMIT 20",
        (registry_number,),
    )
    latest_scan = {}
    if links and links[0].get("result_json"):
        try:
            parsed = json.loads(links[0]["result_json"])
            if isinstance(parsed, dict):
                latest_scan = parsed
        except Exception:
            latest_scan = {}
    return {
        "entry": entry, "history": history or [],
        "scans": links or [], "latest_scan": latest_scan,
    }


def _host_lines(r):
    lines = [
        design.status_field("#%s %s" % (r.get("registry_number"), r.get("host") or "-"),
                            r.get("status") or "UNKNOWN"),
        "IP: %s · Server: %s · HTTP: %s · HTTPS: %s" % (
            r.get("resolved_ip") or "-", r.get("server_tech") or "-",
            r.get("http_status") if r.get("http_status") is not None else "-",
            r.get("https_status") if r.get("https_status") is not None else "-",
        ),
        "Subdomains: %s · Classification: %s · Last scan: %s" % (
            r.get("subdomain_count") if r.get("subdomain_count") is not None else 0,
            r.get("classification") or "-",
            str(r.get("last_scan_at") or r.get("last_verified") or "-")[:19],
        ),
    ]
    if r.get("submitted_by") is not None:
        submitter = str(r.get("submitted_by"))
        if r.get("submitted_username"):
            submitter += " (@" + str(r.get("submitted_username")).lstrip("@") + ")"
        lines.append("Submitted by: %s" % submitter)
    return lines


async def _list_view(page=1, per_page=PER_PAGE, status=None, query=None,
                     sort="number", classification=None):
    page = max(1, int(page or 1))
    rows, total = await get_registry_page(
        page=page, per_page=per_page, filter_status=status, query=query,
        sort=sort, classification=classification,
    )
    pages = max(1, (total + per_page - 1) // per_page)
    lines = [
        design.note("Page %d of %d · total %d hosts." % (page, pages, total)),
        design.field("Search", query or "-"),
        design.field("Status filter", status or "All"),
        design.field("Sort", sort or "number"),
        design.note("Tap a host for its full record, DNS, TLS, ports, subdomains and scan history."),
    ]
    content = []
    for r in rows:
        lines.append("")
        lines.extend(_host_lines(r))
        content.append(InlineKeyboardButton(
            "#%s %s" % (r.get("registry_number"), str(r.get("host") or "-")[:28]),
            callback_data="%s:host:%s" % (PREFIX, r.get("registry_number")),
        ))
    if not rows:
        lines.append(design.note("No hosts match this view."))
    sort_buttons = []
    for key, label in SORTS:
        mark = "✅ " if key == (sort or "number") else ""
        sort_buttons.append(InlineKeyboardButton(
            mark + label,
            callback_data=_callback(1, status, query, key, classification),
        ))
    status_buttons = []
    for value in (None, "ACTIVE", "INACTIVE", "ARCHIVED"):
        mark = "✅ " if (status or None) == value else ""
        status_buttons.append(InlineKeyboardButton(
            mark + (value.title() if value else "All"),
            callback_data=_callback(1, value, query, sort, classification),
        ))
    action_buttons = [
        InlineKeyboardButton("🔍 Search", callback_data=PREFIX + ":search"),
        InlineKeyboardButton("🧹 Clear filters", callback_data=PREFIX + ":clear"),
    ]
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(
            _emoji_get("navigation.previous", "⬅️") + " Prev",
            callback_data=_callback(page - 1, status, query, sort, classification),
        ))
    if page < pages:
        nav.append(InlineKeyboardButton(
            _emoji_get("navigation.next", "➡️") + " Next",
            callback_data=_callback(page + 1, status, query, sort, classification),
        ))
    navigation = nav + [
        [InlineKeyboardButton(BACK, callback_data="nav:back"),
         InlineKeyboardButton(BACK_SUBMENU, callback_data="admin:features")],
        [InlineKeyboardButton(BACK_SECTION, callback_data="admin:menu"),
         InlineKeyboardButton(MAIN_DASHBOARD, callback_data="admin:menu")],
    ]
    markup = layout.make_keyboard(
        content + action_buttons + status_buttons + sort_buttons, navigation,
    )
    return lines, markup, rows


async def registry_list_page(q, page=1, per_page=PER_PAGE, status=None, query=None,
                             sort="number", classification=None):
    """One page of the audited registry table."""
    lines, markup, rows = await _list_view(
        page=page, per_page=per_page, status=status, query=query,
        sort=sort, classification=classification,
    )
    await say(q, admin_page("Registry", lines), markup=markup)


async def handle_text(update, context, text):
    """Complete the registry search prompt."""
    if not context.user_data.get("registry_search_mode"):
        return False
    context.user_data.pop("registry_search_mode", None)
    tg_id = update.effective_user.id
    if not await is_admin(tg_id) or not await has_permission(tg_id, REQUIRED_PERMISSION):
        await update.message.reply_text(
            "Administrator access is required.", reply_markup=back_to_admin_menu(),
        )
        return True
    lines, markup, _rows = await _list_view(page=1, query=text.strip())
    await update.message.reply_text(
        admin_page("Registry", lines), parse_mode="HTML", reply_markup=markup,
    )
    return True


def _dns_summary(scan):
    dns = scan.get("dns") if isinstance(scan, dict) else None
    if not isinstance(dns, dict):
        return "-"
    bits = []
    for key in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
        value = dns.get(key)
        if isinstance(value, dict):
            value = value.get("values") or value.get("value") or value.get("records")
        if value:
            bits.append("%s: %s" % (key, ", ".join(str(v) for v in value) if isinstance(value, (list, tuple)) else value))
    return " | ".join(bits) if bits else "-"


def _tls_summary(scan):
    tls = scan.get("tls") if isinstance(scan, dict) else None
    if not isinstance(tls, dict):
        tls = {}
    cert = scan.get("certificate") if isinstance(scan, dict) and isinstance(scan.get("certificate"), dict) else {}
    issuer = tls.get("issuer") or tls.get("cert_issuer") or cert.get("issuer") or scan.get("cert_issuer")
    expiry = tls.get("expiry") or tls.get("not_after") or cert.get("not_after") or scan.get("cert_not_after")
    bits = []
    if issuer:
        bits.append("Issuer: %s" % issuer)
    if expiry:
        bits.append("Expiry: %s" % expiry)
    if tls.get("version") or scan.get("tls_version"):
        bits.append("Version: %s" % (tls.get("version") or scan.get("tls_version")))
    return " · ".join(bits) if bits else "-"


def _ports_summary(scan):
    ports = scan.get("ports") if isinstance(scan, dict) else None
    if isinstance(ports, dict):
        entries = ports.get("open") or ports.get("results") or ports.get("ports") or []
    elif isinstance(ports, list):
        entries = ports
    else:
        entries = []
    opened = []
    for entry in entries:
        if isinstance(entry, dict):
            if str(entry.get("status") or "OPEN").upper() == "OPEN" or entry.get("open"):
                if entry.get("port") is not None:
                    opened.append(str(entry.get("port")))
        elif entry is not None:
            opened.append(str(entry))
    return ", ".join(dict.fromkeys(opened)) if opened else "-"


def _subdomains_summary(scan):
    if not isinstance(scan, dict):
        return "-"
    block = scan.get("subdomains") if isinstance(scan.get("subdomains"), dict) else {}
    values = []
    for key in ("candidates", "subdomains", "verified", "hosts"):
        raw = block.get(key) if isinstance(block, dict) else None
        if not raw:
            raw = scan.get("subdomains") if not isinstance(scan.get("subdomains"), dict) else None
        for item in raw or []:
            host = item.get("host") if isinstance(item, dict) else item
            if host and str(host).strip():
                values.append(str(host).strip())
    values = list(dict.fromkeys(values))
    return ", ".join(values[:30]) + (" (+%d more)" % (len(values) - 30) if len(values) > 30 else "") if values else "-"


async def registry_host_page(q, registry_number):
    """One host, its stored fields, linked scan evidence and change history."""
    if registry_number is None:
        await page_message(
            q, "Registry Host", [design.note("That host number is not valid.")],
            markup=back_to_admin_menu(), emoji=design.GLYPH["history"],
        )
        return
    detail = await get_registry_detail(registry_number)
    if not detail:
        await page_message(
            q, "Host Not Found",
            [design.note("No registry entry has the number %s." % registry_number)],
            markup=back_to_admin_menu(), emoji=design.GLYPH["history"],
        )
        return
    entry = detail["entry"]
    latest = detail.get("latest_scan") or {}
    lines = [
        design.field("Number", entry.get("registry_number")),
        design.field("Host", entry.get("host")),
        design.field("IP address", entry.get("resolved_ip") or "-"),
        design.field("Server", entry.get("server_tech") or "-"),
        design.field("HTTP", entry.get("http_status") if entry.get("http_status") is not None else "-"),
        design.field("HTTPS", entry.get("https_status") if entry.get("https_status") is not None else "-"),
        design.field("Subdomain count", entry.get("subdomain_count") if entry.get("subdomain_count") is not None else 0),
        design.field("Classification", entry.get("classification") or "-"),
        design.field("Last scan", str(entry.get("last_scan_at") or entry.get("last_verified") or "-")[:19]),
        design.field("Last scan type", entry.get("last_scan_type") or "-"),
        design.field("OS hint", entry.get("os_indicator") or "-"),
        design.field("CDN", entry.get("cdn_proxy") or "-"),
        design.status_field("Status", entry.get("status") or "UNKNOWN"),
        design.field("Confidence", entry.get("confidence") or "-"),
        design.field("First seen", str(entry.get("first_discovered") or "-")[:19]),
        design.field("Monitoring", "ON" if entry.get("monitoring_enabled") else "OFF"),
        design.field("Submitted by", entry.get("submitted_by") or "not recorded"),
        design.field("Submitter username",
                    ("@" + str(entry.get("submitted_username")).lstrip("@"))
                    if entry.get("submitted_username") else "not recorded"),
        design.field("Submission source", entry.get("submission_source") or "not recorded"),
        design.field("Submitted at", str(entry.get("submitted_at"))[:19]
                    if entry.get("submitted_at") else "not recorded"),
        "", "",
        design.category(_emoji_get("ui.glyph_clock_face_four_oclock_ac3102", "🕓"), "DNS / TLS / Ports / Subdomains"),
        design.field("DNS", _dns_summary(latest)),
        design.field("TLS", _tls_summary(latest)),
        design.field("Open ports", _ports_summary(latest)),
        design.field("Subdomains", _subdomains_summary(latest)),
        "",
        design.category(_emoji_get("ui.glyph_bust_in_silhouette_5e5e5e", "🔗"), "Linked Scans"),
    ]
    if detail["scans"]:
        for scan in detail["scans"][:10]:
            lines.append("%s · %s · %s · %s" % (
                scan.get("scan_job_id"), scan.get("scan_type") or "-",
                scan.get("status") or "-", str(scan.get("created_at") or "")[:19],
            ))
    else:
        lines.append(design.note("No scan has been linked to this host yet."))
    lines.extend([
        "",
        design.category(_emoji_get("ui.glyph_clock_face_four_oclock_ac3102", "🕓"), "Change History"),
    ])
    if detail["history"]:
        for row in detail["history"]:
            field = row.get("field_name") or "entry"
            old = row.get("old_value") if row.get("old_value") is not None else "-"
            new = row.get("new_value") if row.get("new_value") is not None else "-"
            lines.append("%s · %s: %s → %s" % (row.get("change_type"), field, old, new))
            lines.append(design.note(str(row.get("changed_at"))[:19]))
    else:
        lines.append(design.note("No changes recorded yet."))
    navigation = [
        [InlineKeyboardButton(BACK, callback_data="nav:back"),
         InlineKeyboardButton(BACK_SUBMENU, callback_data=PREFIX)],
        [InlineKeyboardButton("🔍 Search", callback_data=PREFIX + ":search"),
         InlineKeyboardButton(BACK_SECTION, callback_data="admin:features")],
        [InlineKeyboardButton(MAIN_DASHBOARD, callback_data="admin:menu")],
    ]
    await say(
        q, admin_page("Host #%s" % entry.get("registry_number"), lines),
        markup=layout.make_keyboard(navigation),
    )
