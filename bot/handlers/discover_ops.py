"""Standalone Subdomain Discovery.

The tool starts with a domain, not a command.  A submitted domain is scanned
for a real technical overview, then passed through certificate transparency,
DNS and page-reference discovery.  The result is stored as one discovery
session so the dashboard, individual inspections and exports all read the same
validated evidence.
"""
from bot.ui.emoji import get as _emoji_get
import asyncio
import logging
from urllib.parse import urlparse

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import ContextTypes

from bot.middleware.auth_middleware import check_user_access, rate_limit_check
from security.auth import check_scan_access, is_admin
from security.lockdown import is_lockdown_active
from database.db import get_db, now_iso
from config.settings import Config
from bot.ui import design, screens
from bot.ui.formatting import render, render_pages
from bot.ui.replies import denied
from bot.ui.host_report import discovery_overview_text
from bot.ui import discovery_view
from bot.scan_cache import store_scan
from bot.keyboards.user_kb import scan_running_kb
from bot.services.cancel_service import is_scan_cancelled_async
from bot.handlers.scan_ref import new_scan_ref
from discovery.recursive_discovery.recursive_discovery import recursive_discover
from discovery.subdomain_discovery.subdomain_discovery import (
    discover_subdomains,
    normalise_host,
    probe_candidates,
    registrable_domain,
)
from discovery.page_extractor.page_extractor import extract_hosts_from_text
from discovery.response_intel.integration import augment_discovery
from discovery.response_intel.engine_pipeline import augment_with_engines
from discovery.response_intel.analytics import compare_discoveries, discovery_analytics
from notifications.centre import notify_discovery_completed

logger = logging.getLogger(__name__)


async def _notify_discovery(tg_id, job_id, target, status):
    if not tg_id:
        return
    try:
        from notifications.centre import notify_scan_lifecycle
        await notify_scan_lifecycle(tg_id, job_id, "DISCOVERY", target, status)
    except Exception as e:
        logger.debug("discovery lifecycle notification skipped: %s", e)


def _job_id():
    return new_scan_ref()


def _is_ip_host(value):
    try:
        import ipaddress
        ipaddress.ip_address(str(value or "").strip("[]"))
        return True
    except ValueError:
        return False


def _clean_target(value):
    """Return a normalised hostname or IP address, or None.

    Subdomain Discovery accepts domains, supported URLs, IPv4 and IPv6.
    An IP has no subdomain space; it is routed to the host/IP intelligence
    workflow rather than being rejected as an invalid domain.
    """
    from intelligence.realtime import validate_target

    text = str(value or "").strip()
    if not text:
        return None
    if any(char.isspace() for char in text):
        return None
    ok, host, _error = validate_target(text)
    if not ok or not host:
        return None
    try:
        import ipaddress
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        pass
    normalised = normalise_host(host)
    if not normalised or "." not in normalised:
        return None
    return normalised


def _start_url(host):
    return "https://" + host


def _page_hosts(scan):
    """Hostnames referenced by the page the scanner already fetched."""
    http = (scan or {}).get("http") or {}
    body = http.get("body_snippet")
    if not body:
        return []
    try:
        hosts, _urls = extract_hosts_from_text(body, http.get("final_url") or "")
        return sorted(hosts)
    except Exception:
        return []


def _source_counts(result):
    return result.get("sources") or {}


INSPECT_ALL_LIMIT = 20
CANDIDATES_PER_PAGE = 8
DISCOVERY_INTEL_SECTIONS = (
    "overview", "resources", "relationships", "portal", "history",
    "engines", "provider",
)


def host_columns(hosts):
    """Choose a readable one- or two-column hostname layout.

    The global menu rule permits at most two buttons per row.  Hostnames are
    never truncated; long names use one column and ordinary names use two.
    """
    lengths = [len(str(host or "")) for host in hosts]
    longest = max(lengths) if lengths else 0
    return 1 if longest > 20 else 2


def _host_buttons(job_id, shown, category, page, action="inspect", display_offset=0):
    """Rows of selectable hostname buttons in an adaptive grid.

    Category views show local sequential numbers (1, 2, ...) while callback
    data keeps the stable global candidate number used by the stored record.
    """
    hosts = [str(item.get("host") or "") for _number, item in shown]
    columns = host_columns(hosts)
    glyph = {
        "verified": "✅", "priority": "⭐",
        "unverified": "⚠️", "rejected": "❌",
    }.get(str(category or ""), "🌐")
    buttons = []
    for i in range(0, len(shown), columns):
        row = []
        for offset, (number, item) in enumerate(shown[i:i + columns], start=i + 1):
            host = str(item.get("host") or "")
            row.append(InlineKeyboardButton(
                f"{glyph} {display_offset + offset}. {host}",
                callback_data=f"dscan:{job_id}:{action}:{number}:{category}:{page}",
            ))
        buttons.append(row)
    return buttons


def _origin(payload):
    origin = (payload or {}).get("origin")
    return origin if isinstance(origin, dict) and origin.get("origin") == "image" else None


def _host_origin(payload):
    origin = (payload or {}).get("origin")
    return origin if isinstance(origin, dict) and origin.get("origin") == "host_scan" else None


def _host_back_callback(origin):
    origin = origin or {}
    callback = str(origin.get("back_callback") or "user:usermenu")
    if callback.startswith("scanview:"):
        return callback
    host_scan_id = origin.get("host_scan_id")
    return f"scanview:{host_scan_id}:menu" if host_scan_id else "user:usermenu"


def _image_dashboard_menu(payload):
    """Required Image-Scanner discovery dashboard layout."""
    job_id = (payload or {}).get("job_id") or ""
    counts = discovery_view._counts(payload)
    origin = _origin(payload) or {}
    back_image = (
        f"image:results:{origin.get('image_scan_id')}"
        if origin.get("image_scan_id") else "user:image"
    )
    rows = [
        [
            InlineKeyboardButton(
                f"✅ Verified ({counts['verified']})",
                callback_data=f"dscan:{job_id}:cat:{discovery_view.VERIFIED}:1",
            ),
            InlineKeyboardButton(
                f"⭐ Priority ({counts['priority']})",
                callback_data=f"dscan:{job_id}:cat:{discovery_view.PRIORITY}:1",
            ),
        ],
        [
            InlineKeyboardButton(
                f"⚠️ Unverified ({counts['unverified']})",
                callback_data=f"dscan:{job_id}:cat:{discovery_view.UNVERIFIED}:1",
            ),
            InlineKeyboardButton(
                f"❌ Rejected ({counts['rejected']})",
                callback_data=f"dscan:{job_id}:cat:{discovery_view.REJECTED}:1",
            ),
        ],
    ]
    downloads = []
    if counts["verified"]:
        downloads.append(InlineKeyboardButton(
            "📥 Download Verified",
            callback_data=f"dscan:{job_id}:catdl:{discovery_view.VERIFIED}:1",
        ))
    if counts["priority"]:
        downloads.append(InlineKeyboardButton(
            "📥 Download Priority",
            callback_data=f"dscan:{job_id}:catdl:{discovery_view.PRIORITY}:1",
        ))
    if downloads:
        rows.append(downloads)
    rows.append([
        InlineKeyboardButton("⬅️ Back to Image Scanner", callback_data=back_image),
        InlineKeyboardButton("🏠 Main Dashboard", callback_data="user:menu"),
    ])
    return InlineKeyboardMarkup(rows)


def _dashboard_menu(payload):
    """Four category selectors, one Download menu and navigation."""
    if _origin(payload):
        return _image_dashboard_menu(payload)
    job_id = (payload or {}).get("job_id") or ""
    counts = discovery_view._counts(payload)
    rows = []
    rows.append([
        InlineKeyboardButton(
            f"✅ Verified ({counts['verified']})",
            callback_data=f"dscan:{job_id}:cat:{discovery_view.VERIFIED}:1",
        ),
        InlineKeyboardButton(
            f"⭐ Priority ({counts['priority']})",
            callback_data=f"dscan:{job_id}:cat:{discovery_view.PRIORITY}:1",
        ),
    ])
    rows.append([
        InlineKeyboardButton(
            f"{_emoji_get('ui.glyph_warning_b67de3', '⚠️')} Unverified ({counts['unverified']})",
            callback_data=f"dscan:{job_id}:cat:{discovery_view.UNVERIFIED}:1",
        ),
        InlineKeyboardButton(
            f"{_emoji_get('ui.glyph_cross_mark_dc95ab', '❌')} Rejected ({counts['rejected']})",
            callback_data=f"dscan:{job_id}:cat:{discovery_view.REJECTED}:1",
        ),
    ])
    rows.append([
        InlineKeyboardButton(
            (_emoji_get('ui.all_candidates_0fcf1e', '📋') + " All Candidates"),
            callback_data=f"dscan:{job_id}:list:1",
        ),
        InlineKeyboardButton(
            (_emoji_get('ui.network_intelligence_0e44d2', '🧠') + " Network Intelligence"),
            callback_data=f"dscan:{job_id}:intel:overview",
        ),
    ])
    if counts["verified"]:
        rows.append([InlineKeyboardButton(
            f"{_emoji_get('ui.inspect_all_verified_max_924580', '🔎')} Inspect All Verified (max {INSPECT_ALL_LIMIT})",
            callback_data=f"dscan:{job_id}:all",
        )])
    if (payload or {}).get("inspections"):
        rows.append([InlineKeyboardButton(
            (_emoji_get('ui.last_inspection_report_313a00', '📑') + " Last Inspection Report"),
            callback_data=f"dscan:{job_id}:batch",
        )])
    rows.append([
        InlineKeyboardButton(
            (_emoji_get('reports.generate', '📄') + " Report Preview"),
            callback_data=f"dscan:{job_id}:preview",
        ),
        InlineKeyboardButton(
            (_emoji_get('reports.download', '📥') + " Download"),
            callback_data=f"dscan:{job_id}:download",
        ),
    ])
    host_origin = _host_origin(payload)
    if host_origin:
        rows.append([
            InlineKeyboardButton(
                (_emoji_get('navigation.back', '↩️') + " Back to Host Report"),
                callback_data=_host_back_callback(host_origin),
            ),
            InlineKeyboardButton(
                (_emoji_get('ui.new_discovery_fd7b23', '🔄') + " New Discovery"),
                callback_data="user:discovery",
            ),
        ])
        rows.append([InlineKeyboardButton(
            (_emoji_get('navigation.dashboard', '🏠') + " Main Dashboard"),
            callback_data="user:menu",
        )])
    else:
        rows.append([InlineKeyboardButton(
            (_emoji_get('ui.new_discovery_fd7b23', '🔄') + " New Discovery"), callback_data="user:discovery",
        )])
        rows.extend(_nav_rows("user:usermenu"))
    return InlineKeyboardMarkup(rows)


def _category_menu(payload, category, page=1):
    """Candidate buttons for one category, with readable hostname grids."""
    job_id = (payload or {}).get("job_id") or ""
    rows = discovery_view.category_rows(payload, category)
    total_pages = max(1, (len(rows) + CANDIDATES_PER_PAGE - 1) // CANDIDATES_PER_PAGE)
    try:
        page = int(page)
    except (TypeError, ValueError):
        page = 1
    page = min(max(1, page), total_pages)
    start = (page - 1) * CANDIDATES_PER_PAGE
    shown = rows[start:start + CANDIDATES_PER_PAGE]
    buttons = []
    # Every category hostname opens its complete report.  Rejected rows remain
    # read-only: the scan action re-checks the category and refuses a scan.
    buttons.extend(_host_buttons(
        job_id, shown, category, page, action="inspect",
        display_offset=start,
    ))
    if rows:
        buttons.append([InlineKeyboardButton(
            (_emoji_get('reports.download', '📥') + " Download All"),
            callback_data=f"dscan:{job_id}:catdl:{category}:{page}",
        )])
    if total_pages > 1:
        buttons.append([InlineKeyboardButton(
            (_emoji_get('reports.generate', '📄') + " Page %d of %d") % (page, total_pages),
            callback_data=f"dscan:{job_id}:cat:{category}:{page}",
        )])
        nav = []
        if page > 1:
            nav.append(InlineKeyboardButton(
                ("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data=f"dscan:{job_id}:cat:{category}:{page - 1}",
            ))
        if page < total_pages:
            nav.append(InlineKeyboardButton(
                ("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data=f"dscan:{job_id}:cat:{category}:{page + 1}",
            ))
        if nav:
            buttons.append(nav)
    host_origin = _host_origin(payload)
    if _origin(payload):
        origin = _origin(payload) or {}
        back_image = (
            f"image:results:{origin.get('image_scan_id')}"
            if origin.get("image_scan_id") else "user:image"
        )
        buttons.append([
            InlineKeyboardButton("⬅️ Back to Discovery Dashboard", callback_data=f"dscan:{job_id}:menu"),
            InlineKeyboardButton("🖼️ Back to Image Scanner", callback_data=back_image),
        ])
        buttons.append([InlineKeyboardButton("🏠 Main Dashboard", callback_data="user:menu")])
    elif host_origin:
        buttons.append([
            InlineKeyboardButton("⬅️ Back to Discovery Dashboard", callback_data=f"dscan:{job_id}:menu"),
            InlineKeyboardButton("⬅️ Back to Host Report", callback_data=_host_back_callback(host_origin)),
        ])
        buttons.append([InlineKeyboardButton("🏠 Main Dashboard", callback_data="user:menu")])
    else:
        buttons.extend(_submenu_nav(f"dscan:{job_id}:menu"))
    return InlineKeyboardMarkup(buttons)


def _nav_row(parent):
    from bot.keyboards.user_kb import nav_row
    return nav_row(parent, include_back=False)


def _nav_rows(parent):
    from bot.keyboards.user_kb import back_row
    return [back_row(), _nav_row(parent)]


def _submenu_nav(parent, section="user:usermenu"):
    """Back, Back to Submenu, Back to Section and Main Dashboard."""
    from bot.keyboards.user_kb import (
        BACK_SECTION, BACK_SUBMENU, MAIN_DASHBOARD, back_row,
    )
    return [
        back_row(),
        [
            InlineKeyboardButton(BACK_SUBMENU, callback_data=parent),
            InlineKeyboardButton(BACK_SECTION, callback_data=section),
        ],
        [InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")],
    ]


def _detail_menu(payload, number, category=None, page=1):
    job_id = (payload or {}).get("job_id") or ""
    if category == "list":
        back = f"dscan:{job_id}:list:{page}"
    elif category:
        back = f"dscan:{job_id}:cat:{category}:{page}"
    else:
        back = f"dscan:{job_id}:menu"
    from bot.keyboards.user_kb import (
        BACK_SECTION, BACK_SUBMENU, MAIN_DASHBOARD, back_row,
    )
    origin = _origin(payload) or {}
    candidate = next((item for n, item in discovery_view.numbered_candidates(payload) if n == number), None)
    can_scan = candidate is None or discovery_view.candidate_category(candidate) != discovery_view.REJECTED
    rows = []
    full_callback = (
        f"dscan:{job_id}:inspectfull:{number}:{category or ''}:{page}"
        if origin else f"dscan:{job_id}:inspectfull:{number}"
    )
    if can_scan:
        rows.append([
            InlineKeyboardButton(
                (_emoji_get('ui.run_host_scan_7853b6', '🔍') + " Run Host Scan"),
                callback_data=f"dscan:{job_id}:scan:{number}",
            ),
            InlineKeyboardButton(
                (_emoji_get('reports.generate', '📄') + " View Full Report"),
                callback_data=full_callback,
            ),
        ])
    else:
        rows.append([InlineKeyboardButton(
            (_emoji_get('reports.generate', '📄') + " View Full Report"),
            callback_data=full_callback,
        )])
    rows.append([InlineKeyboardButton(
        (_emoji_get('reports.download', '📥') + " Download"),
        callback_data=f"dscan:{job_id}:inspectdl:{number}:{category or ''}:{page}",
    )])
    host_origin = _host_origin(payload)
    if origin:
        back_image = (
            f"image:results:{origin.get('image_scan_id')}"
            if origin.get("image_scan_id") else "user:image"
        )
        rows.append([
            InlineKeyboardButton("⬅️ Back to Category", callback_data=back),
            InlineKeyboardButton("⬅️ Back to Discovery", callback_data=f"dscan:{job_id}:menu"),
        ])
        rows.append([
            InlineKeyboardButton("🖼️ Back to Image Scanner", callback_data=back_image),
            InlineKeyboardButton("🏠 Main Dashboard", callback_data="user:menu"),
        ])
    elif host_origin:
        rows.append([
            InlineKeyboardButton("⬅️ Back to Category", callback_data=back),
            InlineKeyboardButton("⬅️ Back to Discovery", callback_data=f"dscan:{job_id}:menu"),
        ])
        rows.append([
            InlineKeyboardButton("⬅️ Back to Host Report", callback_data=_host_back_callback(host_origin)),
            InlineKeyboardButton("🏠 Main Dashboard", callback_data="user:menu"),
        ])
    else:
        rows.extend([
            back_row(),
            [
                InlineKeyboardButton(BACK_SUBMENU, callback_data=back),
                InlineKeyboardButton(BACK_SECTION, callback_data=f"dscan:{job_id}:menu"),
            ],
            [InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")],
        ])
    return InlineKeyboardMarkup(rows)


def _format_menu(job_id, kind, back_callback, scope_arg=""):
    """One Download menu: format choices appear only after Download is chosen."""
    formats = (
        ("pdf", _emoji_get('reports.pdf', '📄') + " PDF"),
        ("csv", _emoji_get('reports.csv', '📊') + " CSV"),
        ("xlsx", _emoji_get('ui.excel_11eb15', '📗') + " Excel XLSX"),
    )
    rows = []
    for index in range(0, len(formats), 2):
        row = []
        for fmt, label in formats[index:index + 2]:
            if kind == "category":
                callback = f"dscan:{job_id}:catexport:{scope_arg}:{fmt}"
            elif kind == "inspect":
                callback = f"dscan:{job_id}:inspectexport:{scope_arg}:{fmt}"
            elif kind == "batch":
                callback = f"dscan:{job_id}:batchexport:{fmt}"
            else:
                callback = f"dscan:{job_id}:export:{fmt}"
            row.append(InlineKeyboardButton(label, callback_data=callback))
        rows.append(row)
    rows.append([InlineKeyboardButton(
        (_emoji_get('navigation.back', '↩️') + " Back"), callback_data=back_callback,
    )])
    return InlineKeyboardMarkup(rows)


def _category_payload(payload, category):
    """A payload copy holding only the selected category's candidates."""
    payload = payload if isinstance(payload, dict) else {}
    result = dict(payload.get("discovery") or {})
    rows = discovery_view.category_rows(payload, category)
    keep = {id(item) for _n, item in rows}
    result["candidates"] = [
        item for item in (result.get("candidates") or [])
        if id(item) in keep
    ]
    if category == discovery_view.REJECTED:
        result["rejected"] = list(result.get("rejected") or [])
    copy = dict(payload)
    copy["discovery"] = result
    copy["category"] = category
    return copy


def _menu(job_id, rows, page=1, payload=None):
    """All-candidates pager with stable numbering and page navigation.

    Rejected names are evidence only, so they are not offered as selectable
    working hosts here either; the rejected category still lists them.
    """
    rows = [
        (number, item) for number, item in rows
        if discovery_view.candidate_category(item) != discovery_view.REJECTED
    ]
    buttons = []
    total_pages = max(1, (len(rows) + CANDIDATES_PER_PAGE - 1) // CANDIDATES_PER_PAGE)
    try:
        page = int(page)
    except (TypeError, ValueError):
        page = 1
    page = min(max(1, page), total_pages)
    start = (page - 1) * CANDIDATES_PER_PAGE
    numbered = rows[start:start + CANDIDATES_PER_PAGE]
    buttons.extend(_host_buttons(job_id, numbered, "list", page))
    if total_pages > 1:
        buttons.append([InlineKeyboardButton(
            (_emoji_get('reports.generate', '📄') + " Page %d of %d") % (page, total_pages),
            callback_data=f"dscan:{job_id}:list:{page}",
        )])
        nav = []
        if page > 1:
            nav.append(InlineKeyboardButton(
                ("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data=f"dscan:{job_id}:list:{page - 1}"
            ))
        if page < total_pages:
            nav.append(InlineKeyboardButton(
                ("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data=f"dscan:{job_id}:list:{page + 1}"
            ))
        if nav:
            buttons.append(nav)
    buttons.extend(_submenu_nav(f"dscan:{job_id}:menu"))
    return InlineKeyboardMarkup(buttons)


def discovery_start_text():
    lines = [
        design.category(design.GLYPH["discovery"], "Subdomain Discovery"), "",
        design.note("Submit a domain or URL to discover its subdomains."),
        design.field("Input", "domain, URL, IPv4 or IPv6 address"),
        design.note("The input is normalised to its hostname before discovery."),
        design.field("Examples", "example.co.ke · example.com"),
        design.note("IPv4 and IPv6 are accepted. An IP has no subdomain space, so it runs the IP/host intelligence scanner instead."),
        "",
        design.note("Send the domain or IP address as your next message."),
    ]
    return render("\n".join(lines))


def discovery_start_markup():
    return InlineKeyboardMarkup(_nav_rows("user:usermenu"))


async def discover_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    args = context.args or []
    text = update.effective_message.text or ""
    if args:
        target = " ".join(args)
    else:
        parts = text.split(None, 1)
        target = parts[1].strip() if len(parts) > 1 else ""
    if not target:
        # The next typed domain must start discovery, exactly like the button.
        if context is not None and getattr(context, "user_data", None) is not None:
            context.user_data["discovery_mode"] = True
        await update.effective_message.reply_text(
            discovery_start_text(), parse_mode="HTML",
            reply_markup=discovery_start_markup(),
        )
        return
    await run_discovery(update, context, target)


def _discovery_progress_text(host, job_id, percent, stage, elapsed=0, counts=None,
                              status="RUNNING"):
    counts = counts or {}
    return "\n".join([
        design.category(design.GLYPH["scan"], "Discovery Running"), "",
        design.field("Domain", host),
        design.field("Session", job_id),
        design.field("Current operation", stage),
        design.field("Candidates checked", counts.get("candidates", "In progress")),
        design.field("Verified results", counts.get("verified", "Pending")),
        design.field("Priority results", counts.get("priority", "Pending")),
        design.field("Unverified results", counts.get("unverified", "Pending")),
        design.field("Rejected results", counts.get("rejected", "Pending")),
        design.field("Elapsed time", "%ds" % int(elapsed or 0)),
        design.field("Completion status", status),
        f"{design.progress_bar(percent)}  {percent}%",
    ])


def discovery_cancelled_text(host, job_id):
    """The clean end screen for a cancelled discovery."""
    return "\n".join([
        design.category(design.GLYPH["cancel"], "Subdomain Discovery Cancelled"),
        "",
        design.field("Domain", host),
        design.field("Session", job_id),
        design.field("Status", "CANCELLED"),
        "",
        "The operation was cancelled successfully.",
        "No completed discovery report was generated.",
        "",
        "You can submit another domain or return to the dashboard.",
    ])


def discovery_cancelled_markup():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton(
            (_emoji_get('ui.try_another_domain_1ac139', '🔄') + " Try Another Domain"), callback_data="user:discovery",
        )],
        *_nav_rows("user:usermenu"),
    ])


async def _mark_discovery_cancelled(db, job_id, msg, host, overview=None, tg_id=None):
    """Close one cancelled discovery without pretending it completed."""
    now = now_iso()
    await db.update(
        "discovery_sessions",
        {"status": "CANCELLED", "finished_at": now},
        "session_id=?", (job_id,),
    )
    await db.update(
        "scan_jobs",
        {"status": "CANCELLED", "finished_at": now},
        "job_id=?", (job_id,),
    )
    await _notify_discovery(tg_id, job_id, host, "CANCELLED")
    stored_overview = isinstance(overview, dict) and bool(overview.get("host"))
    if stored_overview:
        payload = {
            "job_id": job_id,
            "domain": overview.get("host") or host,
            "registrable_domain": registrable_domain(overview.get("host") or host),
            "target": host,
            "timestamp": now,
            "status": "CANCELLED",
            "cancelled": True,
            "overview": overview,
            "discovery": {
                "domain": overview.get("host") or host,
                "candidates": [], "confirmed": [], "priority": [],
                "unverified": [], "unresolved": [], "unavailable": [],
                "rejected": [], "special_candidates": [], "sources": {},
                "cancelled": True,
                "counts": {"candidates": 0, "priority": 0, "verified": 0,
                           "unverified": 0, "failed": 0, "rejected": 0},
            },
            "inspections": [],
        }
        store_scan(job_id, "DISCOVERY", payload,
                   report_text=discovery_view.full_report(payload),
                   summary=discovery_view.dashboard(payload), user_id=tg_id)
        try:
            import json as _json
            await db.update(
                "scan_jobs", {"result_json": _json.dumps(payload)},
                "job_id=?", (job_id,),
            )
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
    lines = [
        discovery_cancelled_text(host, job_id),
        "",
        design.note(
            "Completed evidence was kept; unfinished checks are not verified results."
        ),
    ]
    markup = discovery_cancelled_markup()
    try:
        await msg.edit_text(render("\n".join(lines)), parse_mode="HTML", reply_markup=markup)
    except Exception as e:
        if "not modified" in str(e).lower():
            return
        try:
            await msg.reply_text(
                render("\n".join(lines)), parse_mode="HTML", reply_markup=markup,
            )
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)


async def _load_previous_discovery(db, tg_id, target, current_job_id):
    """The latest completed discovery for the same target and user."""
    rows = await db.fetchall(
        "SELECT job_id, target, result_json FROM scan_jobs "
        "WHERE scan_type='DISCOVERY' AND status='COMPLETED' "
        "AND user_telegram_id=? AND job_id<>? AND result_json IS NOT NULL "
        "ORDER BY id DESC LIMIT 5",
        (tg_id, current_job_id),
    )
    wanted = normalise_host(target)
    for row in rows:
        try:
            import json as _json
            payload = _json.loads(row.get("result_json") or "{}")
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
            continue
        if not isinstance(payload, dict):
            continue
        previous_target = (
            payload.get("domain") or payload.get("target") or row.get("target")
        )
        if normalise_host(previous_target) == wanted:
            return payload
    return None


async def _persist_network_intel(db, job_id, host, discovery):
    """Persist graph edges and evidence rows for later investigation."""
    if not isinstance(discovery, dict):
        return
    evidence_rows = []
    for row in (discovery.get("network_evidence") or [])[:220]:
        if not isinstance(row, dict):
            continue
        evidence_rows.append((
            row.get("evidence_id"), job_id, host, row.get("kind"),
            row.get("value"), row.get("source"), row.get("location"),
            row.get("status"), row.get("confidence"),
            row.get("observed_at") or now_iso(), row.get("detail"),
        ))
    link_rows = []
    for edge in (discovery.get("relationships") or {}).get("edges") or []:
        if not isinstance(edge, dict):
            continue
        link_rows.append((
            edge.get("id"), job_id, edge.get("source"), edge.get("relation"),
            edge.get("target"), " | ".join(edge.get("evidence") or [])[:1000],
            edge.get("confidence"), edge.get("status"),
            edge.get("observed_at") or now_iso(),
        ))
        if len(link_rows) >= 300:
            break
    try:
        if evidence_rows:
            await db.conn.executemany(
                "INSERT INTO network_evidence "
                "(evidence_id, session_id, target, kind, value, source, location, "
                "status, confidence, observed_at, detail) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                evidence_rows,
            )
        if link_rows:
            await db.conn.executemany(
                "INSERT INTO infrastructure_links "
                "(link_id, session_id, source_entity, relation, target_entity, "
                "evidence, confidence, status, observed_at) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                link_rows,
            )
        if evidence_rows or link_rows:
            await db.conn.commit()
    except Exception as e:
        try:
            await db.conn.rollback()
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
        logger.debug("network intelligence persistence skipped: %s", e)


async def run_discovery(update: Update, context: ContextTypes.DEFAULT_TYPE, target,
                        job_id=None):
    """Run one standalone discovery session and show its overview + dashboard.

    ``job_id`` lets an Image Scanner session create the link before discovery
    starts, so cancelling the image scan can also signal its child discovery.
    """
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_scan_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    if not await rate_limit_check(tg_id, "discovery"):
        await denied(update, "Discovery rate limit exceeded. Try again later.",
                     title="Rate Limit")
        return
    host = _clean_target(target)
    message = update.effective_message
    message = update.effective_message
    if not host:
        await message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["warning"], "Invalid Discovery Target"), "",
                design.field("Input", discovery_view.safe_text(str(target)[:120])),
                design.warning("Enter a valid domain, hostname, URL, IPv4 or IPv6 address."),
            ])),
            parse_mode="HTML",
            reply_markup=discovery_start_markup(),
        )
        return
    if _is_ip_host(host):
        # An IP address has no DNS subdomain space.  Do not discard it: run
        # the shared host/IP intelligence workflow and explain the limit.
        original = str(target or host).strip()
        await message.reply_text(
            render("\n".join([
                design.category((_emoji_get('ui.glyph_earth_globe_europe_africa_757ce7', '🌍')), "IP Address Target"), "",
                design.field("Original input", original),
                design.field("Target", host),
                design.note(
                    "DNS-based subdomain enumeration is not applicable to a literal IP address."
                ),
                design.note(
                    "Running the IP/host intelligence scanner for the available results."
                ),
            ])),
            parse_mode="HTML",
        )
        from bot.handlers.scan_run import run_single_scan
        logger.info("discovery IP handoff tg=%s ip=%s", tg_id, host)
        scan = await run_single_scan(
            update, context, original, "auto", [],
        )
        if isinstance(scan, dict):
            scan["original_target"] = original
            scan["ip_target"] = True
        return scan
    username = getattr(update.effective_user, "username", None)
    job_id = job_id or _job_id()
    db = await get_db()
    await db.insert("discovery_sessions", {
        "session_id": job_id, "user_telegram_id": tg_id, "target": host,
        "depth": Config.DISCOVERY_DEPTH, "status": "RUNNING", "created_at": now_iso(),
    })
    await db.insert("scan_jobs", {
        "job_id": job_id, "user_telegram_id": tg_id, "scan_type": "DISCOVERY",
        "target": target, "status": "RUNNING", "mode": "discovery",
        "created_at": now_iso(), "started_at": now_iso(), "cancel_flag": 0,
    })
    import time as _time
    state = {"percent": 0, "stage": "initialising", "last": 0.0,
             "started": _time.monotonic(), "counts": None}

    async def report(percent, stage):
        """Edit the running message with the stage that actually ran."""
        import time as _time
        # Once the user cancels, the clean cancellation screen must not be
        # overwritten by a late progress stage (which would also restore the
        # Cancel button).
        if await is_scan_cancelled_async(db, job_id):
            return
        state["percent"] = max(state["percent"], int(percent))
        state["stage"] = stage
        now = _time.monotonic()
        if state["last"] and now - state["last"] < 1.2 and int(percent) < 100:
            return
        state["last"] = now
        try:
            await msg.edit_text(
                render(_discovery_progress_text(
                    host, job_id, state["percent"], stage,
                    elapsed=now - state["started"], counts=state.get("counts"),
                )),
                parse_mode="HTML",
                reply_markup=scan_running_kb(job_id, "discovery"),
            )
        except Exception as e:
            logger.debug("discovery progress update skipped: %s", e)

    msg = await message.reply_text(
        render(_discovery_progress_text(host, job_id, 0, "initialising")),
        parse_mode="HTML",
        reply_markup=scan_running_kb(job_id, "discovery"),
    )
    try:
        from scanner.host_scanner.host_scanner import scan_host
        from scanner.host_scanner.host_scanner import _probe_subdomain

        async def scan_progress(percent, stage):
            await report(min(50, int(percent) // 2), stage)

        overview = await scan_host(
            host, mode="custom",
            options={
                "dns": True, "http": True, "ip": True, "server": True,
                "ports": False, "subdomains": False,
            },
            job_id=job_id, progress=scan_progress,
        )
        if str(overview.get("status") or "").upper() == "CANCELLED":
            await _mark_discovery_cancelled(db, job_id, msg, host, overview, tg_id)
            return
        if str(overview.get("status") or "").upper() == "ERROR":
            # A blocked target cannot produce a discovery overview or useful
            # candidates.  Stop honestly instead of presenting an empty
            # "completed" discovery.
            error_text = "; ".join(
                str(item) for item in (overview.get("errors") or [])
                if str(item).strip()
            ) or "The target could not be scanned."
            failed_at = now_iso()
            await db.update(
                "discovery_sessions",
                {"status": "FAILED", "finished_at": failed_at},
                "session_id=?", (job_id,),
            )
            await db.update(
                "scan_jobs",
                {"status": "FAILED", "finished_at": failed_at,
                 "error": error_text[:500]},
                "job_id=?", (job_id,),
            )
            await _notify_discovery(tg_id, job_id, host, "FAILED")
            try:
                await msg.edit_text(
                    render("\n".join([
                        design.category(design.GLYPH["bad"], "Discovery Failed"), "",
                        design.field("Domain", host),
                        design.field("Session", job_id),
                        design.warning(discovery_view.safe_text(error_text)[:300]),
                        "",
                        design.note("No discovery report was stored."),
                    ])),
                    parse_mode="HTML",
                    reply_markup=discovery_start_markup(),
                )
            except Exception as e:
                logger.error("discovery failed message update failed: %s", e)
            return
        overview["job_id"] = job_id
        page_hosts = _page_hosts(overview)

        cancel_event = asyncio.Event()
        stop_monitor = asyncio.Event()

        async def _watch_cancel(stop):
            while not stop.is_set():
                if await is_scan_cancelled_async(db, job_id):
                    cancel_event.set()
                    return
                await asyncio.sleep(0.5)

        monitor = asyncio.create_task(_watch_cancel(stop_monitor))
        discovery_task = asyncio.create_task(discover_subdomains(
            host, page_hosts=page_hosts, cancel_check=cancel_event.is_set,
            progress=lambda pct, stage: report(55 + int(pct * 0.25), stage),
        ))
        recursive_task = asyncio.create_task(recursive_discover(
            _start_url(host), max_depth=Config.DISCOVERY_DEPTH, max_hosts=50,
        ))
        try:
            while True:
                pending = [task for task in (discovery_task, recursive_task)
                           if not task.done()]
                if not pending:
                    break
                await asyncio.wait(pending, timeout=0.5,
                                   return_when=asyncio.FIRST_COMPLETED)
                if cancel_event.is_set() and not recursive_task.done():
                    recursive_task.cancel()
        finally:
            stop_monitor.set()
            monitor.cancel()
            try:
                await monitor
            except (asyncio.CancelledError, Exception):
                pass
        if discovery_task.cancelled():
            discovery = {
                "domain": host, "registrable_domain": registrable_domain(host),
                "candidates": [], "confirmed": [], "priority": [], "unverified": [],
                "unresolved": [], "unavailable": [], "rejected": [],
                "special_candidates": [], "sources": {}, "cancelled": True,
                "counts": {"candidates": 0, "priority": 0, "verified": 0,
                           "unverified": 0, "failed": 0, "rejected": 0},
            }
        else:
            discovery = discovery_task.result()
        try:
            recursive = recursive_task.result()
        except asyncio.CancelledError:
            recursive = {"hosts": {}, "by_depth": {}, "total": 0}
        except Exception as e:
            if isinstance(discovery, Exception):
                raise discovery
            logger.warning("recursive discovery failed: %s", e)
            recursive = {"hosts": {}, "by_depth": {}, "total": 0}
        if isinstance(discovery, Exception):
            raise discovery
        try:
            state["counts"] = discovery_view._counts({"discovery": discovery})
        except Exception:
            state["counts"] = None
        await report(82, "qualifying priority candidates")
        # The priority-probe stage is its own phase, so it needs its own cancel
        # watcher: otherwise a cancel pressed during probing would be ignored
        # and a half-finished discovery would be reported as complete.
        probe_stop = asyncio.Event()
        probe_monitor = asyncio.create_task(_watch_cancel(probe_stop))
        try:
            discovery = await probe_candidates(
                discovery, _probe_subdomain,
                limit=None,
                cancel_check=cancel_event.is_set,
            )
        finally:
            probe_stop.set()
            probe_monitor.cancel()
            try:
                await probe_monitor
            except (asyncio.CancelledError, Exception):
                pass
        cancelled = bool(cancel_event.is_set() or discovery.get("cancelled"))
        discovery["job_id"] = job_id
        if not cancelled:
            await report(86, "mining response resources")
            try:
                discovery = await augment_discovery(
                    discovery, overview=overview, probe=_probe_subdomain,
                    cancel_check=cancel_event.is_set,
                    progress=lambda pct, stage: report(
                        86 + int(pct * 0.06), stage
                    ),
                )
            except asyncio.CancelledError:
                raise
            except Exception as e:
                logger.exception("response intelligence failed")
                discovery["response_intel_error"] = str(e)[:300]
                discovery.setdefault("errors", []).append(
                    "Response intelligence: %s" % str(e)[:200]
                )
            cancelled = bool(cancel_event.is_set() or discovery.get("cancelled"))
        if not cancelled:
            # Engine triage runs after response mining: it re-checks candidates
            # that resolved but were not confirmed, using a second engine, and
            # keeps the existing validator as the only classifier.
            try:
                discovery = await augment_with_engines(
                    discovery, probe=_probe_subdomain,
                    cancel_check=cancel_event.is_set,
                    emit=lambda pct, stage: report(92 + int(pct * 0.03), stage),
                )
            except asyncio.CancelledError:
                raise
            except Exception as e:
                logger.exception("http engine stage failed")
                discovery["http_engines_error"] = str(e)[:300]
            cancelled = bool(cancel_event.is_set() or discovery.get("cancelled"))
        if not cancelled:
            previous = await _load_previous_discovery(db, tg_id, host, job_id)
            if previous:
                try:
                    discovery["history"] = compare_discoveries(previous, discovery)
                except Exception as e:
                    logger.error("discovery history comparison failed: %s", e)
        discovery.setdefault("analytics", discovery_analytics(discovery))
        await report(95, "preparing the discovery report")
        origin = None
        try:
            user_data = getattr(context, "user_data", None)
            if isinstance(user_data, dict):
                origin = user_data.pop("discovery_origin:%s" % job_id, None)
        except Exception:
            origin = None
        payload = {
            "job_id": job_id,
            "origin": origin if isinstance(origin, dict) else None,
            "domain": host,
            "registrable_domain": registrable_domain(host),
            "target": target,
            "timestamp": now_iso(),
            "status": "CANCELLED" if cancelled else "COMPLETED",
            "cancelled": cancelled,
            "overview": overview,
            "discovery": discovery,
            "recursive": {
                "total": recursive.get("total", 0),
                "by_depth": recursive.get("by_depth") or {},
            },
            "source_counts": _source_counts(discovery),
            "rejected": discovery.get("rejected") or [],
            "inspections": [],
        }
        # Preserve discovery history.  A cancelled discovery keeps completed
        # evidence but never runs the completion notification or registry pass.
        from registry.registry import add_or_update_host
        from notifications.centre import notify_host_registered
        for item in discovery.get("candidates") or []:
            attempts = ((item.get("http") or {}).get("attempts") or [])
            status_code = next(
                (a.get("status") for a in reversed(attempts)
                 if isinstance(a, dict) and isinstance(a.get("status"), int)),
                None,
            )
            source = ", ".join(item.get("sources") or [item.get("source") or "discovery"])
            try:
                await db.insert("discovered_hosts", {
                    "session_id": job_id,
                    "host": item.get("host"),
                    "resolved_ip": (item.get("addresses") or [None])[0],
                    "http_status": status_code,
                    "classification": item.get("status"),
                    "source": source,
                    "depth": item.get("level", 0),
                    "discovered_at": item.get("discovered_at") or now_iso(),
                })
            except Exception as e:
                logger.error("discovered host store failed: %s", e)
        if not cancelled:
            for item in discovery.get("candidates") or []:
                if str(item.get("status") or "").upper() != "LIVE":
                    continue
                attempts = ((item.get("http") or {}).get("attempts") or [])
                status_code = next(
                    (a.get("status") for a in reversed(attempts)
                     if isinstance(a, dict) and isinstance(a.get("status"), int)),
                    None,
                )
                try:
                    number, is_new = await add_or_update_host(item.get("host"), {
                        "resolved_ip": (item.get("addresses") or [None])[0],
                        "http_status": status_code,
                        "discovery_source": "subdomain discovery",
                        "confidence": "VERIFIED",
                        "submitted_by": tg_id,
                        "submitted_username": username,
                        "submission_source": "subdomain discovery",
                    })
                    if is_new:
                        await notify_host_registered(tg_id, item.get("host"), number)
                except Exception as e:
                    logger.error("registry update failed for %s: %s", item.get("host"), e)

        report_text = discovery_view.full_report(payload)
        store_scan(job_id, "DISCOVERY", payload, report_text=report_text,
                   summary=discovery_view.dashboard(payload), user_id=tg_id)
        await _persist_network_intel(db, job_id, host, discovery)
        try:
            import json as _json
            await db.update(
                "scan_jobs",
                {"result_json": _json.dumps(payload)},
                "job_id=?", (job_id,),
            )
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
        finished_at = now_iso()
        final_status = "CANCELLED" if cancelled else "COMPLETED"
        await db.update(
            "discovery_sessions",
            {"status": final_status, "finished_at": finished_at,
             "total_discovered": len(discovery.get("candidates") or [])},
            "session_id=?", (job_id,),
        )
        await db.update(
            "scan_jobs",
            {"status": final_status, "finished_at": finished_at,
             "result_summary": discovery_view.dashboard(payload)[:500]},
            "job_id=?", (job_id,),
        )
        if cancelled:
            await _notify_discovery(tg_id, job_id, host, "CANCELLED")
        if not cancelled:
            try:
                await notify_discovery_completed(
                    tg_id, host, len(discovery.get("confirmed") or []),
                    len(discovery.get("candidates") or []), job_id=job_id,
                )
            except Exception as e:
                logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
            # The mandated special ISP Ledger check is part of the initial host
            # overview, so a verified finding still produces its separate alert.
            try:
                from bot.handlers.scan_run import _send_isp_ledger_alert
                await _send_isp_ledger_alert(update, tg_id, overview)
            except Exception as e:
                logger.error("ISP Ledger alert check failed: %s", e)

        if cancelled:
            counts = discovery.get("counts") or {}
            lines = [
                discovery_cancelled_text(host, job_id),
                "",
                design.field("Candidates collected", counts.get("candidates", 0)),
                design.field("Verified before cancellation", counts.get("verified", 0)),
                design.note(
                    "Partial evidence is kept in discovery history; it is not "
                    "presented as a completed report."
                ),
            ]
            try:
                await msg.edit_text(
                    render("\n".join(lines)), parse_mode="HTML",
                    reply_markup=discovery_cancelled_markup(),
                )
            except Exception as e:
                if "not modified" not in str(e).lower():
                    await message.reply_text(
                        render("\n".join(lines)), parse_mode="HTML",
                        reply_markup=discovery_cancelled_markup(),
                    )
            return

        if _origin(payload):
            # Image Scanner flow: replace the progress message with the
            # discovery dashboard and its four categories.  No extraction-only
            # or technical submenu is left in front of the result.
            dashboard_text = discovery_view.image_dashboard(payload)
            dashboard_pages = render_pages(dashboard_text)
            try:
                await msg.edit_text(
                    dashboard_pages[0], parse_mode="HTML",
                    reply_markup=_image_dashboard_menu(payload),
                    disable_web_page_preview=True,
                )
            except Exception:
                await message.reply_text(
                    dashboard_pages[0], parse_mode="HTML",
                    reply_markup=_image_dashboard_menu(payload),
                    disable_web_page_preview=True,
                )
            for page in dashboard_pages[1:]:
                await message.reply_text(page, parse_mode="HTML")
            return
        # The compact overview is discovery context only.  The full technical
        # assessment belongs to the Host Scanner handoff.
        overview_pages = render_pages(discovery_overview_text(overview))
        try:
            await msg.edit_text(overview_pages[0], parse_mode="HTML",
                                disable_web_page_preview=True)
        except Exception:
            await message.reply_text(overview_pages[0], parse_mode="HTML",
                                     disable_web_page_preview=True)
        for page in overview_pages[1:]:
            await message.reply_text(page, parse_mode="HTML")

        dashboard_pages = render_pages(discovery_view.dashboard(payload))
        for index, page in enumerate(dashboard_pages):
            last = index == len(dashboard_pages) - 1
            await message.reply_text(
                page, parse_mode="HTML",
                reply_markup=_dashboard_menu(payload) if last else None,
                disable_web_page_preview=True,
            )
    except asyncio.CancelledError:
        await _mark_discovery_cancelled(db, job_id, msg, host, tg_id=tg_id)
        raise
    except Exception as e:
        logger.exception("discovery failed")
        await db.update(
            "discovery_sessions",
            {"status": "FAILED", "finished_at": now_iso()},
            "session_id=?", (job_id,),
        )
        await db.update(
            "scan_jobs",
            {"status": "FAILED", "finished_at": now_iso(), "error": str(e)[:500]},
            "job_id=?", (job_id,),
        )
        await _notify_discovery(tg_id, job_id, host, "FAILED")
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "Discovery Failed"), "",
                design.field("Session", job_id),
                design.warning(discovery_view.safe_text(str(e)[:300])),
            ])),
            parse_mode="HTML",
            reply_markup=discovery_start_markup(),
        )


async def _reply(q, text, markup=None):
    pages = render_pages(text)
    for index, page in enumerate(pages):
        last = index == len(pages) - 1
        await q.message.reply_text(
            page, parse_mode="HTML",
            reply_markup=markup if last else None,
            disable_web_page_preview=True,
        )


def _back_markup(job_id):
    return InlineKeyboardMarkup(_submenu_nav(f"dscan:{job_id}:menu"))


def _batch_markup(job_id):
    return InlineKeyboardMarkup([
        [InlineKeyboardButton(
            (_emoji_get('reports.download', '📥') + " Download"),
            callback_data=f"dscan:{job_id}:batchdl",
        )],
        *_submenu_nav(f"dscan:{job_id}:menu"),
    ])


def _intel_menu(job_id):
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton((_emoji_get('ui.overview_d6d6f3', '🌐') + " Overview"), callback_data=f"dscan:{job_id}:intel:overview"),
            InlineKeyboardButton((_emoji_get('ui.resources_f111db', '📡') + " Resources"), callback_data=f"dscan:{job_id}:intel:resources"),
        ],
        [
            InlineKeyboardButton((_emoji_get('ui.relationships_5f0a32', '🔗') + " Relationships"), callback_data=f"dscan:{job_id}:intel:relationships"),
            InlineKeyboardButton((_emoji_get('ui.portal_633a18', '🛡️') + " Portal"), callback_data=f"dscan:{job_id}:intel:portal"),
        ],
        [
            InlineKeyboardButton((_emoji_get('ui.provider_b16e5e', '🏢') + " Provider"), callback_data=f"dscan:{job_id}:intel:provider"),
            InlineKeyboardButton((_emoji_get('ui.engines_b270a5', '🧰') + " Engines"), callback_data=f"dscan:{job_id}:intel:engines"),
        ],
        [
            InlineKeyboardButton((_emoji_get('ui.history_d22951', '🗂️') + " History"), callback_data=f"dscan:{job_id}:intel:history"),
        ],
        [InlineKeyboardButton((_emoji_get('reports.generate', '📄') + " Full Report"), callback_data=f"dscan:{job_id}:preview")],
        *_submenu_nav(f"dscan:{job_id}:menu"),
    ])


async def _screen(q, text, markup=None):
    """Replace the current discovery screen, falling back to a new message."""
    pages = render_pages(text)
    first, rest = pages[0], pages[1:]
    message = None
    edited = False
    if screens.is_stale(q) or screens.keeps_report(q):
        # A tap on an older screen or a report opens the new screen at the
        # current interaction point instead of rewriting history.
        await _clear_keyboard(q)
        message = await q.message.reply_text(
            first, parse_mode="HTML",
            reply_markup=markup if not rest else None,
            disable_web_page_preview=True,
        )
    else:
        for target in (q, getattr(q, "message", None)):
            method = getattr(target, "edit_message_text", None)
            if method is None:
                continue
            try:
                message = await method(
                    first, parse_mode="HTML",
                    reply_markup=markup if not rest else None,
                    disable_web_page_preview=True,
                )
                edited = True
                break
            except Exception as e:
                if "not modified" in str(e).lower():
                    screens.remember(q, q.message, "screen")
                    return
    if not edited:
        await _clear_keyboard(q)
        message = await q.message.reply_text(
            first, parse_mode="HTML",
            reply_markup=markup if not rest else None,
            disable_web_page_preview=True,
        )
    for index, page in enumerate(rest):
        last = index == len(rest) - 1
        message = await q.message.reply_text(
            page, parse_mode="HTML",
            reply_markup=markup if last else None,
            disable_web_page_preview=True,
        )
    screens.remember(q, message, "screen")


async def _clear_keyboard(q):
    for target in (q, getattr(q, "message", None)):
        method = getattr(target, "edit_message_reply_markup", None)
        if method is None:
            continue
        try:
            await method(reply_markup=None)
            return
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
            continue


async def _stored_batch_scans(batch):
    """Load the individual scan results for one inspect-all batch."""
    from bot.scan_cache import get_scan, load_scan
    scans = {}
    for record in batch.get("results") or []:
        job_id = record.get("job_id")
        if not job_id:
            continue
        cached = get_scan(job_id) or await load_scan(job_id)
        if cached and isinstance(cached.get("result"), dict):
            scans[job_id] = cached["result"]
    return scans


async def _send_batch_report(q, payload, batch):
    scans = await _stored_batch_scans(batch)
    await _reply(q, discovery_view.inspection_report(payload, batch, scans),
                 _batch_markup(payload.get("job_id")))


async def _persist_discovery_payload(job_id, payload, tg_id):
    """Keep a mutated discovery payload in the cache and on disk."""
    from bot.scan_cache import store_scan
    text = discovery_view.full_report(payload)
    store_scan(
        job_id, "DISCOVERY", payload, report_text=text,
        summary=discovery_view.dashboard(payload), user_id=tg_id,
    )
    try:
        import json as _json
        db = await get_db()
        await db.update(
            "scan_jobs", {"result_json": _json.dumps(payload)}, "job_id=?", (job_id,),
        )
    except Exception as e:
        logger.error("discovery payload update failed: %s", e)


async def handle_discovery_callback(q, context, tg_id, data):
    """Navigate a stored discovery session without losing its evidence."""
    from bot.scan_cache import get_scan, load_scan
    from security.auth import is_admin

    parts = (data or "").split(":")
    job_id = parts[1] if len(parts) > 1 else ""
    action = parts[2] if len(parts) > 2 else "menu"
    arg = parts[3] if len(parts) > 3 else ""
    arg2 = parts[4] if len(parts) > 4 else ""
    arg3 = parts[5] if len(parts) > 5 else ""
    if not job_id or not job_id.startswith("SCAN-"):
        await _reply(q, render("\n".join([
            design.category(design.GLYPH["bad"], "Discovery Not Found"), "",
            design.warning("The discovery reference is invalid."),
        ])), _back_markup("invalid"))
        return
    cached = get_scan(job_id) or await load_scan(job_id)
    if not cached or cached.get("kind") != "DISCOVERY":
        # The result payload is written when discovery finishes.  A session
        # that is still running, or stopped by a restart, must not be called
        # "expired".
        db = await get_db()
        row = await db.fetchone(
            "SELECT user_telegram_id, target, status, error FROM scan_jobs "
            "WHERE job_id=? AND scan_type='DISCOVERY'",
            (job_id,),
        )
        if row and (row.get("user_telegram_id") in (None, tg_id)
                    or await is_admin(tg_id)):
            status = str(row.get("status") or "").upper()
            lines = [
                design.field("Domain", row.get("target")),
                design.field("Discovery reference", job_id),
                design.status_field("Status", status),
            ]
            markup = InlineKeyboardMarkup(_nav_rows("user:usermenu"))
            if status in ("RUNNING", "PENDING", "STARTED"):
                title, emoji = "Discovery In Progress", design.GLYPH["scan"]
                lines.append(design.note(
                    "The discovery is still running. Its live progress message "
                    "stays active in this chat."
                ))
                markup = InlineKeyboardMarkup([
                    [InlineKeyboardButton(
                        (_emoji_get('navigation.cancel', '❌') + " Cancel Discovery"),
                        callback_data=f"scan_cancel:{job_id}:discovery",
                    )],
                    *_nav_rows("user:usermenu"),
                ])
            elif status in ("FAILED", "ERROR"):
                title, emoji = "Discovery Failed", design.GLYPH["bad"]
                if row.get("error"):
                    lines.append(design.warning(discovery_view.safe_text(str(row.get("error")))[:300]))
                lines.append(design.note("No discovery report was stored."))
            elif status == "CANCELLED":
                title, emoji = "Subdomain Discovery Cancelled", design.GLYPH["cancel"]
                lines = [
                    design.field("Domain", row.get("target")),
                    design.field("Discovery reference", job_id),
                    "",
                    "The operation was cancelled successfully.",
                    "No completed discovery report was generated.",
                    "",
                    "You can submit another domain or return to the dashboard.",
                ]
                markup = discovery_cancelled_markup()
            elif status == "INTERRUPTED":
                title, emoji = "Discovery Interrupted", design.GLYPH["warning"]
                lines.append(design.note(
                    "The service restarted before this discovery finished. "
                    "Run it again to collect fresh evidence."
                ))
            else:
                title, emoji = "Discovery Report Unavailable", design.GLYPH["warning"]
                lines.append(design.note("No stored discovery payload is available."))
            await _screen(q, render("\n".join([
                design.category(emoji, title), "", *lines,
            ])), markup)
            return
        await _reply(q, render("\n".join([
            design.category(design.GLYPH["bad"], "Discovery Not Found"), "",
            design.warning("The session expired or does not exist. Start a new discovery."),
        ])), discovery_start_markup())
        return
    owner = cached.get("user_id")
    if owner is None:
        if not await is_admin(tg_id):
            await _reply(q, render("\n".join([
                design.category(design.GLYPH["denied"], "Unauthorized"), "",
                design.warning("This discovery session belongs to another user."),
            ])), _back_markup(job_id))
            return
    elif owner != tg_id and not await is_admin(tg_id):
        await _reply(q, render("\n".join([
            design.category(design.GLYPH["denied"], "Unauthorized"), "",
            design.warning("This discovery session belongs to another user."),
        ])), _back_markup(job_id))
        return

    payload = cached.get("result") or {}
    rows = discovery_view.numbered_candidates(payload)

    if action in ("menu", "home"):
        text = (discovery_view.image_dashboard(payload) if _origin(payload)
                else discovery_view.dashboard(payload))
        await _screen(q, text, _dashboard_menu(payload))
        return

    if action == "list":
        try:
            page_number = int(arg) if arg else 1
        except (TypeError, ValueError):
            page_number = 1
        text = render("\n".join([
            design.category(design.GLYPH["discovery"], "All Candidates"), "",
            design.note(
                "Use the category views for verified, priority, rejected and "
                "inconclusive results."
            ),
        ]))
        await _screen(q, text, _menu(job_id, rows, page_number, payload))
        return

    if action == "cat":
        category = arg if arg in discovery_view.CATEGORY_TITLES else discovery_view.VERIFIED
        try:
            page_number = int(arg2) if arg2 else 1
        except (TypeError, ValueError):
            page_number = 1
        await _screen(
            q,
            discovery_view.category_text(payload, category, page_number),
            _category_menu(payload, category, page_number),
        )
        return

    if action == "download":
        await _screen(q, render("\n".join([
            design.category(_emoji_get('reports.download', '📥'), "Download Discovery Report"), "",
            design.field("Target", payload.get("domain") or (payload.get("discovery") or {}).get("domain")),
            design.note("Choose the format for the full discovery report."),
        ])), _format_menu(job_id, "report", f"dscan:{job_id}:menu"))
        return

    if action == "catdl":
        category = arg if arg in discovery_view.CATEGORY_TITLES else discovery_view.VERIFIED
        await _screen(q, render("\n".join([
            design.category(_emoji_get('reports.download', '📥'), "Download Category Results"), "",
            design.field("Category", discovery_view.CATEGORY_TITLES[category][1]),
            design.field("Hosts", len(discovery_view.category_rows(payload, category))),
            design.note("Choose the format. The file contains every host in this category."),
        ])), _format_menu(
            job_id, "category", f"dscan:{job_id}:cat:{category}:{arg2 or 1}",
            scope_arg=category,
        ))
        return

    if action == "batchdl":
        await _screen(q, render("\n".join([
            design.category(_emoji_get('reports.download', '📥'), "Download Inspection Report"), "",
            design.note("Choose the format for the last inspection report."),
        ])), _format_menu(job_id, "batch", f"dscan:{job_id}:batch"))
        return

    if action == "catexport":
        category = arg if arg in discovery_view.CATEGORY_TITLES else discovery_view.VERIFIED
        fmt = arg2 if arg2 in ("pdf", "csv", "xlsx") else "pdf"
        from bot.report_export import build_discovery_export
        from bot.user_identity import get_user_identity
        identity = await get_user_identity(owner if owner is not None else tg_id)
        filtered = _category_payload(payload, category)
        doc, filename = await build_discovery_export(
            filtered, fmt, owner=identity,
        )
        from bot.ui.delivery import send_document_with_controls
        await send_document_with_controls(
            q.message, doc, f"{job_id}-{category}.{fmt}",
            controls=_category_menu(payload, category, 1),
            info_text="\n".join([
                design.category("📥", "Category Report Ready"),
                design.field("Category", discovery_view.CATEGORY_TITLES[category][1]),
                design.field("Hosts", len(discovery_view.category_rows(payload, category))),
                design.field("Format", fmt.upper()),
                design.note("The document follows this message with category controls attached."),
            ]),
        )
        return

    if action == "inspectdl":
        try:
            number = int(arg)
        except (TypeError, ValueError):
            number = 0
        category = arg2 if arg2 in discovery_view.CATEGORY_TITLES or arg2 == "list" else None
        back = f"dscan:{job_id}:inspect:{number}:{category or ''}:{arg3 or 1}"
        await _screen(q, render("\n".join([
            design.category(_emoji_get('reports.download', '📥'), "Download Host Report"), "",
            design.note("Choose the format for this host report."),
        ])), _format_menu(job_id, "inspect", back, scope_arg=str(number)))
        return

    if action in ("inspect", "scan", "inspectfull", "inspectexport"):
        try:
            number = int(arg)
        except (TypeError, ValueError):
            number = 0
        category = (
            arg2 if arg2 in discovery_view.CATEGORY_TITLES or arg2 == "list"
            else None
        )
        try:
            page_number = int(arg3) if arg3 else 1
        except (TypeError, ValueError):
            page_number = 1
        match = next((item for n, item in rows if n == number), None)
        if match is None:
            await _screen(q, render("\n".join([
                design.category(design.GLYPH["warning"], "Finding Not Found"), "",
                design.warning("That numbered candidate is no longer available."),
            ])), _back_markup(job_id))
            return
        # Re-check the stored classification at the action boundary.  A stale
        # or manipulated callback cannot turn a rejected name into a working
        # host or start a Host Scan for it.
        if discovery_view.candidate_category(match) == discovery_view.REJECTED and action == "scan":
            host = str(match.get("host") or "")
            reason = discovery_view.candidate_reason(match)
            await _screen(q, render("\n".join([
                design.category(design.GLYPH["failed"], "Rejected / Not Working"),
                "",
                design.field("Hostname", host),
                design.field("Classification", "Rejected / not working"),
                design.field("Evidence", reason),
                design.note(
                    "This name failed the verification requirements. Its report "
                    "is read-only; it cannot be opened as a working host or scanned."
                ),
            ])), _back_markup(job_id))
            return
        if action == "inspect":
            # Selecting a host opens one complete report.  No DNS/IP/TLS
            # technical submenus are placed in the discovery flow.
            report = discovery_view.candidate_full_report(payload, number)
            await _screen(
                q, report or "No evidence was recorded for this candidate.",
                _detail_menu(payload, number, category, page_number),
            )
            return
        if action in ("inspectfull", "inspectexport"):
            report = discovery_view.candidate_full_report(payload, number)
            if report is None:
                await _screen(q, render("\n".join([
                    design.category(design.GLYPH["warning"], "Finding Not Found"),
                    "",
                    design.warning("That numbered candidate is no longer available."),
                ])), _back_markup(job_id))
                return
            back = (
                f"dscan:{job_id}:inspect:{number}:{category or ''}:{page_number}"
            )
            if action == "inspectexport":
                from bot.report_export import build_discovery_export
                from bot.user_identity import get_user_identity
                fmt = arg2 if arg2 in ("pdf", "csv", "xlsx") else "pdf"
                identity = await get_user_identity(owner if owner is not None else tg_id)
                doc, _filename = await build_discovery_export(
                    payload, fmt, owner=identity, text=report,
                    candidate_number=number,
                )
                host = str(match.get("host") or "candidate").replace("/", "_")
                from bot.ui.delivery import send_document_with_controls
                await send_document_with_controls(
                    q.message, doc, f"{job_id}-{host}.{fmt}",
                    controls=_detail_menu(payload, number, category, page_number),
                    info_text="\n".join([
                        design.category("📥", "Host Report Ready"),
                        design.field("Hostname", host),
                        design.field("Discovery reference", job_id),
                        design.field("Format", fmt.upper()),
                        design.note("The document follows this message with host controls attached."),
                    ]),
                )
                return
            markup = InlineKeyboardMarkup([
                [InlineKeyboardButton(
                    (_emoji_get('reports.download', '📥') + " Download"),
                    callback_data=f"dscan:{job_id}:inspectdl:{number}:{category or ''}:{page_number}",
                )],
                *_submenu_nav(back, section=f"dscan:{job_id}:menu"),
            ])
            await _screen(q, report, markup)
            return
        await _clear_keyboard(q)
        from bot.handlers.scan_run import run_single_scan
        host = str(match.get("host") or "")
        if category == "list":
            back_callback = f"dscan:{job_id}:list:{page_number}"
        elif category:
            back_callback = (
                f"dscan:{job_id}:inspect:{number}:{category}:{page_number}"
            )
        else:
            back_callback = f"dscan:{job_id}:menu"
        await q.message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["scan"], "Inspecting Candidate"), "",
                design.field("Hostname", host),
                design.field("Discovery reference", job_id),
                design.note(
                    "Running the shared Host Scanner against this hostname "
                    "with a new host scan reference."
                ),
            ])),
            parse_mode="HTML",
        )
        scan_result = await run_single_scan(
            type("DiscoveryUpdate", (), {
                "effective_user": q.from_user,
                "effective_message": q.message,
            })(),
            context, host, "custom", ["ports"],
            discovery_origin={
                "discovery_ref": job_id,
                "host": host,
                "back_callback": back_callback,
            },
        )
        if isinstance(scan_result, dict) and scan_result.get("job_id"):
            state = str(scan_result.get("status") or "").upper()
            if state not in ("FAILED", "ERROR", "INTERRUPTED"):
                payload.setdefault("handoffs", []).append({
                    "host": host,
                    "job_id": scan_result.get("job_id"),
                    "discovery_ref": job_id,
                    "at": now_iso(),
                })
                await _persist_discovery_payload(job_id, payload, tg_id)
        # The completed host report carries its own six actions, including
        # Back to Discovery Session.  No extra session menu is appended.
        return

    if action == "intel":
        section = arg if arg in DISCOVERY_INTEL_SECTIONS else "overview"
        await _screen(
            q, discovery_view.network_intelligence_text(payload, section),
            _intel_menu(job_id),
        )
        return

    if action == "all":
        verified = discovery_view.verified_candidates(payload)
        if not verified:
            await _reply(q, render("\n".join([
                design.category(design.GLYPH["warning"], "No Verified Hosts"), "",
                design.note("No candidate answered on HTTP or HTTPS, so there is nothing to inspect."),
            ])), _back_markup(job_id))
            return
        selected = verified[:INSPECT_ALL_LIMIT]
        await _clear_keyboard(q)
        await q.message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["scan"], "Inspecting Verified Subdomains"),
                "",
                design.field("Eligible verified hosts", len(verified)),
                design.field("Selected for this batch", len(selected)),
                design.field("Batch limit", INSPECT_ALL_LIMIT),
                design.field("Remaining outside batch", max(0, len(verified) - len(selected))),
                design.field(
                    "Batch selection",
                    "first %d verified hosts in priority order" % len(selected),
                ),
                design.note("Each hostname gets its own separated Host Scanner evidence."),
                design.note("Tap Cancel on the running host scan to stop the batch."),
            ])),
            parse_mode="HTML",
        )
        from bot.handlers.scan_run import run_single_scan
        records = []
        cancelled = False
        for item in selected:
            host = str(item.get("host") or "")
            scan = await run_single_scan(
                type("DiscoveryUpdate", (), {
                    "effective_user": q.from_user,
                    "effective_message": q.message,
                })(),
                context, host, "custom", ["ports"],
                discovery_origin={
                    "discovery_ref": job_id,
                    "host": host,
                    "back_callback": f"dscan:{job_id}:menu",
                },
            )
            if not scan:
                records.append({"host": host, "state": "FAILED", "job_id": None})
                await asyncio.sleep(0)
                continue
            state = str(scan.get("status") or "").upper()
            if state in ("FAILED", "ERROR", "INTERRUPTED"):
                records.append({
                    "host": host, "state": "FAILED",
                    "job_id": scan.get("job_id"),
                })
                await asyncio.sleep(0)
                continue
            if state == "CANCELLED":
                cancelled = True
                records.append({
                    "host": host, "state": "CANCELLED",
                    "job_id": scan.get("job_id"),
                })
                break
            records.append({
                "host": host, "state": "INSPECTED",
                "job_id": scan.get("job_id"),
            })
            await asyncio.sleep(0)
        done_hosts = {record.get("host") for record in records}
        for item in selected:
            host = str(item.get("host") or "")
            if host not in done_hosts:
                records.append({"host": host, "state": "NOT INSPECTED", "job_id": None})
        batch = {
            "started_at": now_iso(),
            "finished_at": now_iso(),
            "eligible": len(verified),
            "limit": INSPECT_ALL_LIMIT,
            "selected": [str(item.get("host") or "") for item in selected],
            "results": records,
            "inspected": sum(1 for row in records if row.get("state") == "INSPECTED"),
            "not_inspected": sum(
                1 for row in records
                if row.get("state") in ("NOT INSPECTED", "CANCELLED")
            ),
            "cancelled": cancelled,
            "failed": sum(1 for row in records if row.get("state") == "FAILED"),
        }
        payload.setdefault("inspections", []).append(batch)
        await _persist_discovery_payload(job_id, payload, tg_id)
        await _send_batch_report(q, payload, batch)
        return

    if action == "preview":
        text = discovery_view.full_report(payload)
        markup = InlineKeyboardMarkup([
            [
                InlineKeyboardButton((_emoji_get('ui.pdf_6a6c02', '📥') + " PDF"), callback_data=f"dscan:{job_id}:export:pdf"),
                InlineKeyboardButton((_emoji_get('reports.csv', '📊') + " CSV"), callback_data=f"dscan:{job_id}:export:csv"),
            ],
            [InlineKeyboardButton((_emoji_get('ui.excel_11eb15', '📗') + " Excel"), callback_data=f"dscan:{job_id}:export:xlsx")],
            *_submenu_nav(f"dscan:{job_id}:menu"),
        ])
        await _screen(q, text, markup)
        return

    if action in ("batch", "batchexport"):
        batches = payload.get("inspections") or []
        if not batches:
            await _reply(q, render("\n".join([
                design.category(design.GLYPH["warning"], "No Inspection Batch"), "",
                design.note("Run Inspect All Verified first."),
            ])), _back_markup(job_id))
            return
        batch = batches[-1]
        if action == "batch":
            await _send_batch_report(q, payload, batch)
            return
        from bot.report_export import build_discovery_export
        from bot.user_identity import get_user_identity
        scans = await _stored_batch_scans(batch)
        text = discovery_view.inspection_report(payload, batch, scans)
        fmt = arg if arg in ("pdf", "csv", "xlsx") else "pdf"
        identity = await get_user_identity(owner if owner is not None else tg_id)
        doc, _filename = await build_discovery_export(
            payload, fmt, owner=identity, text=text, batch=batch, scans=scans,
        )
        from bot.ui.delivery import send_document_with_controls
        await send_document_with_controls(
            q.message, doc, f"{job_id}-inspection.{fmt}",
            controls=InlineKeyboardMarkup(_nav_rows("user:usermenu")),
            info_text="\n".join([
                design.category("📥", "Inspection Report Ready"),
                design.field("Discovery reference", job_id),
                design.field("Format", fmt.upper()),
                design.note("The document follows this message with navigation controls attached."),
            ]),
        )
        return

    if action == "export":
        from bot.report_export import build_discovery_export
        from bot.user_identity import get_user_identity
        text = discovery_view.full_report(payload)
        fmt = arg if arg in ("pdf", "csv", "xlsx") else "pdf"
        identity = await get_user_identity(owner if owner is not None else tg_id)
        doc, _filename = await build_discovery_export(
            payload, fmt, owner=identity, text=text,
        )
        from bot.ui.delivery import send_document_with_controls
        await send_document_with_controls(
            q.message, doc, f"{job_id}.{fmt}",
            controls=_dashboard_menu(payload),
            info_text="\n".join([
                design.category("📥", "Discovery Report Ready"),
                design.field("Discovery reference", job_id),
                design.field("Format", fmt.upper()),
                design.note("The document follows this message with discovery controls attached."),
            ]),
        )
        return

    await _reply(q, render("\n".join([
        design.category(design.GLYPH["warning"], "Unknown Discovery Action"), "",
        design.warning("That action is not available."),
    ])), _back_markup(job_id))
