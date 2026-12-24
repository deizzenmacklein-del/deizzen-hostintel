"""Merged My Reports screen for every user scan type and status.

Scan History is no longer a separate screen.  Every caller's scans (host,
discovery, image, port, TLS and WebSocket) are listed newest first with search,
type/status filters, pagination, Open, and Download for completed or partial
scans only.
"""
from urllib.parse import quote, unquote

from telegram import InlineKeyboardButton

from bot.keyboards import layout
from bot.keyboards.user_kb import back_text, dashboard_text
from bot.ui import design
from bot.ui.emoji import get as _emoji_get
from database.db import get_db

PER_PAGE = 8
REPORT_KINDS = (
    ("HOST_SCAN", "Host Scanner"),
    ("DISCOVERY", "Subdomain Discovery"),
    ("IMAGE_SCAN", "Image Scanner"),
    ("PORT_SCAN", "Port & Scanner"),
    ("SNI_SCAN", "TLS & SNI"),
    ("WS_TEST", "WebSocket Tester"),
)
REPORT_STATUSES = ("COMPLETED", "PARTIAL", "FAILED", "CANCELLED", "RUNNING", "PENDING")


def type_label(kind):
    label = dict(REPORT_KINDS).get(str(kind or "").upper())
    return label or str(kind or "Scan")


def _type_code(kind):
    return str(kind or "").upper()


async def _image_rows(tg_id):
    try:
        from image_scanner import store
        rows, _page, _pages, _total = await store.history(tg_id, 1, 1000)
        return rows or []
    except Exception:
        return []


def _image_identity(row):
    roots = row.get("root_domains") or []
    name = str(row.get("filename") or "image")
    if roots:
        suffix = roots[0] + ((" + %d more" % (len(roots) - 1)) if len(roots) > 1 else "")
        return "%s (%s)" % (name, suffix)
    return "%s (no public domain)" % name


async def report_items(tg_id, query=None, kind=None, status=None):
    """All user scans in every status, newest first, with optional filters."""
    db = await get_db()
    scan_rows = await db.fetchall(
        "SELECT job_id, scan_type, target, status, created_at FROM scan_jobs "
        "WHERE user_telegram_id=? ORDER BY id DESC LIMIT 1000", (tg_id,),
    )
    items = []
    for row in scan_rows:
        scan_kind = _type_code(row.get("scan_type") or "HOST_SCAN")
        items.append({
            "kind": scan_kind,
            "type": type_label(scan_kind),
            "ref": row.get("job_id"),
            "target": row.get("target") or "-",
            "status": str(row.get("status") or "UNKNOWN").upper(),
            "created_at": row.get("created_at") or "",
            "open_cb": (
                "dscan:%s:menu" % row.get("job_id")
                if scan_kind == "DISCOVERY" else "scanview:%s:menu" % row.get("job_id")
            ),
            "download_cb": "export:%s:menu" % row.get("job_id"),
            "source": "scan",
        })
    for row in await _image_rows(tg_id):
        ref = row.get("image_scan_id")
        items.append({
            "kind": "IMAGE_SCAN",
            "type": type_label("IMAGE_SCAN"),
            "ref": ref,
            "target": _image_identity(row),
            "status": str(row.get("status") or "UNKNOWN").upper(),
            "created_at": row.get("created_at") or "",
            "open_cb": "image:open:%s" % ref,
            "download_cb": "image:export:%s:menu" % ref,
            "source": "image",
        })
    query = str(query or "").strip().lower()
    kind = _type_code(kind) if kind else None
    status = str(status or "").strip().upper() or None
    filtered = []
    for item in items:
        if kind and item["kind"] != kind:
            continue
        if status and item["status"] != status:
            continue
        if query:
            haystack = " ".join(
                str(item.get(key) or "") for key in ("target", "ref", "type", "status", "kind")
            ).lower()
            if query not in haystack:
                continue
        filtered.append(item)
    filtered.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
    return filtered


def _filter_callback(kind=None, status=None, query=None, page=1):
    parts = ["user:reports", "page", str(max(1, int(page or 1)))]
    if kind:
        parts.append("kind=%s" % _type_code(kind))
    if status:
        parts.append("status=%s" % str(status).upper())
    if query:
        parts.append("q=%s" % quote(str(query), safe=""))
    return ":".join(parts)


def parse_report_tail(tail):
    """Parse ``page:N[:kind=...][:status=...][:q=...]`` callback tail."""
    page, kind, status, query = 1, None, None, None
    parts = [part for part in str(tail or "").split(":") if part]
    for index, part in enumerate(parts):
        if part.isdigit():
            page = max(1, int(part))
        elif part.startswith("kind="):
            kind = part.split("=", 1)[1]
        elif part.startswith("status="):
            status = part.split("=", 1)[1]
        elif part.startswith("q="):
            query = unquote(part.split("=", 1)[1])
        elif part == "filter" and index + 2 < len(parts):
            key, value = parts[index + 1], parts[index + 2]
            if key == "type":
                kind = value
            elif key == "status":
                status = value
    return {"page": page, "kind": kind, "status": status, "query": query}


def build_report_view(items, page=1, per_page=PER_PAGE, query=None, kind=None, status=None):
    """Return rendered text and keyboard for one page of the merged list."""
    page = max(1, int(page or 1))
    total = len(items)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    shown = items[(page - 1) * per_page:page * per_page]
    lines = [
        design.category(_emoji_get('ui.glyph_page_facing_up_c898d4', '📄'), "My Reports"), "",
        design.field("Page", "%d of %d" % (page, pages)),
        design.field("Total scans", total),
        design.field("Search", query or "-"),
        design.field("Type filter", type_label(kind) if kind else "All types"),
        design.field("Status filter", status or "All statuses"), "",
        design.note("Every scan type and every status is listed newest first. Completed and partial scans can be opened or downloaded."),
    ]
    content = []
    for item in shown:
        glyph, _word = design.status_word(item["status"])
        lines.extend([
            "",
            "%s %s · %s" % (glyph, item["type"], item["ref"]),
            "%s · %s · %s" % (
                str(item["target"])[:140], item["status"],
                str(item["created_at"])[:16].replace("T", " "),
            ),
        ])
        content.append(InlineKeyboardButton(
            (_emoji_get('ui.glyph_open_file_folder_ccb8de', '📂') + " Open %s") % str(item["target"])[:28],
            callback_data=item["open_cb"],
        ))
        if item["status"] in ("COMPLETED", "PARTIAL"):
            content.append(InlineKeyboardButton(
                (_emoji_get('reports.download', '📥') + " Download"),
                callback_data=item["download_cb"],
            ))
    if not shown:
        lines.append(design.note("No scans match this view."))
    filter_buttons = [InlineKeyboardButton(
        (_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅') + " All") if not kind else "All types",
        callback_data=_filter_callback(kind=None, status=status, query=query, page=1),
    )]
    for code, label in REPORT_KINDS:
        mark = "✅ " if kind == code else ""
        filter_buttons.append(InlineKeyboardButton(
            "%s%s" % (mark, label),
            callback_data=_filter_callback(kind=code, status=status, query=query, page=1),
        ))
    status_buttons = []
    for value in REPORT_STATUSES:
        mark = "✅ " if status == value else ""
        status_buttons.append(InlineKeyboardButton(
            "%s%s" % (mark, value.title()),
            callback_data=_filter_callback(kind=kind, status=value, query=query, page=1),
        ))
    search_row = [InlineKeyboardButton(
        (_emoji_get('users.search', '🔍') + " Search"),
        callback_data="user:reports:search",
    ), InlineKeyboardButton(
        (_emoji_get('ui.export_history_excel_a2ea76', '📗') + " Export Reports (Excel)"),
        callback_data="user:history:export",
    )]
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(
            (_emoji_get('navigation.previous', '⬅️') + " Prev"),
            callback_data=_filter_callback(kind=kind, status=status, query=query, page=page - 1),
        ))
    if page < pages:
        nav.append(InlineKeyboardButton(
            (_emoji_get('navigation.next', '➡️') + " Next"),
            callback_data=_filter_callback(kind=kind, status=status, query=query, page=page + 1),
        ))
    navigation = nav + [
        InlineKeyboardButton(back_text(), callback_data="nav:back"),
        InlineKeyboardButton(dashboard_text(), callback_data="user:menu"),
    ]
    content.extend(search_row + filter_buttons + status_buttons)
    markup = layout.make_keyboard(content, navigation)
    return "\n".join(lines), markup


async def show_user_reports_merged(q, tg_id, page=1, per_page=PER_PAGE, query=None,
                                   kind=None, status=None):
    from bot.handlers.callbacks import replace_screen
    from bot.ui.formatting import render
    items = await report_items(tg_id, query=query, kind=kind, status=status)
    text, markup = build_report_view(
        items, page=page, per_page=per_page, query=query, kind=kind, status=status,
    )
    await replace_screen(q, render(text), markup=markup)
