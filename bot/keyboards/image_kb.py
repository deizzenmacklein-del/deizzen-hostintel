"""Inline keyboards for the Image Scanner.

Layout standard: two related buttons per row.  A full-width row is used only
for a long label or a single important action.  Individual hostname toggles
keep one row each so every hostname can be selected independently.
"""
from bot.ui.emoji import get as _emoji_get
from telegram import InlineKeyboardButton, InlineKeyboardMarkup
from bot.keyboards import layout

BACK_LABEL = (_emoji_get('navigation.back', '↩️') + " Back")
BACK_SECTION_LABEL = (_emoji_get('navigation.back_section', '↩️') + " Back to Section")
DASHBOARD_LABEL = (_emoji_get('navigation.dashboard', '🏠') + " Back to Main Dashboard")
IMAGE_BACK_LABEL = (_emoji_get('navigation.back', '↩️') + " Back to Image Scanner")
SHORT_DASHBOARD_LABEL = (_emoji_get('navigation.dashboard', '🏠') + " Main Dashboard")


def _btn(label, callback_data):
    return InlineKeyboardButton(label, callback_data=callback_data)


def _pair(left, right):
    """Two related buttons side by side."""
    return [left, right]


def _vertical_nav(parent="user:image"):
    """Standard navigation: Back beside Back to Section, Dashboard full width."""
    return [
        _pair(_btn(BACK_LABEL, "nav:back"), _btn(BACK_SECTION_LABEL, parent)),
        [_btn(DASHBOARD_LABEL, "user:menu")],
    ]


def _short(text, limit):
    """Trim a label with an ellipsis so identifying text stays visible."""
    value = str(text or "")
    if len(value) <= limit:
        return value
    return value[:max(1, limit - 1)].rstrip() + "…"


def _image_nav(scan_id=None):
    """Image Scanner navigation: main menu beside the dashboard."""
    return [_pair(
        _btn(IMAGE_BACK_LABEL, "user:image"),
        _btn(SHORT_DASHBOARD_LABEL, "user:menu"),
    )]


def image_menu_kb(has_scan=False):
    """The one canonical Image Scanner menu, two buttons per row."""
    rows = [
        _pair(
            _btn((_emoji_get('ui.upload_image_71d33b', '📤') + " Upload Image"), "image:upload"),
            _btn((_emoji_get('ui.automatic_image_scan_b5eef2', '⚡') + " Automatic Image Scan"), "image:auto"),
        ),
    ]
    if has_scan:
        rows.append(_pair(
            _btn((_emoji_get('ui.extracted_targets_63a043', '🎯') + " Extracted Targets"), "image:latest"),
            _btn((_emoji_get('ui.scan_results_4b0589', '📊') + " Scan Results"), "image:results"),
        ))
        rows.append([_btn((_emoji_get('ui.scanner_settings_57c9a4', '⚙️') + " Scanner Settings"), "image:settings")])
    else:
        rows.append(_pair(
            _btn((_emoji_get('ui.scan_results_4b0589', '📊') + " Scan Results"), "image:results"),
            _btn((_emoji_get('ui.scanner_settings_57c9a4', '⚙️') + " Scanner Settings"), "image:settings"),
        ))
    rows.extend(_vertical_nav("user:usermenu"))
    return layout.make_keyboard(rows)


def image_upload_kb():
    return layout.make_keyboard(_vertical_nav("user:image"))


def image_processing_kb(scan_id):
    return layout.make_keyboard([[
        _btn(
            (_emoji_get('navigation.cancel', '❌') + " Cancel Image Scan"),
            "image:cancel:%s" % scan_id,
        ),
    ]])


def image_cancelled_kb():
    return layout.make_keyboard([
        [_btn((_emoji_get('ui.upload_another_fb648a', '🖼️') + " Upload Another"), "image:upload")],
    ] + _vertical_nav("user:image"))


def image_result_kb(scan):
    scan_id = scan.get("image_scan_id")
    targets = scan.get("targets") or []
    rows = []
    if targets:
        rows.append(_pair(
            _btn(
                (_emoji_get('ui.extracted_targets_63a043', '🎯') + " Extracted Targets"),
                "image:targets:%s:1" % scan_id,
            ),
            _btn(
                (_emoji_get('ui.scan_results_4b0589', '📊') + " Scan Results"),
                "image:results:%s" % scan_id,
            ),
        ))
    else:
        rows.append([_btn(
            (_emoji_get('ui.upload_another_fb648a', '🖼️') + " Upload Another"),
            "image:upload",
        )])
    rows.extend(_image_nav())
    return layout.make_keyboard(rows)


def image_targets_kb(scan, page=1, per_page=8):
    scan_id = scan.get("image_scan_id")
    targets = scan.get("targets") or []
    total = max(1, (len(targets) + per_page - 1) // per_page)
    page = min(max(1, int(page or 1)), total)
    start = (page - 1) * per_page
    shown = targets[start:start + per_page]
    selected = [item for item in targets if item.get("selected")]
    rows = []
    # One selectable hostname per row: each toggle is independent.
    for item in shown:
        mark = "☑️" if item.get("selected") else "⬜"
        host = str(item.get("normalized") or "")
        rows.append([_btn(
            "%s %s. %s" % (mark, item.get("target_number"), _short(host, 28)),
            "image:toggle:%s:%s:%d" % (scan_id, item.get("target_number"), page),
        )])
    if total > 1:
        nav = []
        if page > 1:
            nav.append(_btn(
                (_emoji_get('navigation.previous', '⬅️') + " Prev"),
                "image:targets:%s:%d" % (scan_id, page - 1),
            ))
        if page < total:
            nav.append(_btn(
                (_emoji_get('navigation.next', '➡️') + " Next"),
                "image:targets:%s:%d" % (scan_id, page + 1),
            ))
        if nav:
            rows.append(nav)
        rows.append([_btn(
            (_emoji_get('reports.generate', '📄') + " Page %d of %d") % (page, total),
            "image:targets:%s:%d" % (scan_id, page),
        )])
    if targets:
        rows.append(_pair(
            _btn(("🔍 Scan Selected (%d)") % len(selected), "image:scanselected:%s" % scan_id),
            _btn("🌐 Discover Subdomains", "image:roots:%s" % scan_id),
        ))
        all_selected = len(targets) > 0 and len(selected) == len(targets)
        if all_selected:
            rows.append([_btn("🔄 Clear All", "image:clearselection:%s" % scan_id)])
        else:
            rows.append([_btn("☑️ Select All", "image:selectall:%s" % scan_id)])
    else:
        rows.append([_btn(
            (_emoji_get('ui.upload_another_fb648a', '🖼️') + " Upload Another"),
            "image:upload",
        )])
    rows.extend(_image_nav())
    return layout.make_keyboard(rows)


def image_target_kb(scan, item):
    scan_id = scan.get("image_scan_id")
    number = item.get("target_number")
    rows = [
        _pair(
            _btn(
                (_emoji_get('ui.scan_this_host_6ff5fa', '🖥️') + " Scan this Host"),
                "image:scanone:%s:%s" % (scan_id, number),
            ),
            _btn(
                ("☑️ Selected") if item.get("selected") else ("⬜ Select"),
                "image:toggle:%s:%s:1" % (scan_id, number),
            ),
        ),
    ]
    if item.get("root_domain") and "LOCAL" not in str(item.get("classification") or ""):
        rows.append([_btn(
            ("🔍 Discover %s") % _short(item.get("root_domain"), 26),
            "image:discoverone:%s:%s" % (scan_id, number),
        )])
    rows.append([_btn(
        "↩️ Back to Extracted Targets",
        "image:targets:%s:1" % scan_id,
    )])
    rows.extend(_image_nav())
    return layout.make_keyboard(rows)


def image_roots_kb(scan, selected_roots):
    scan_id = scan.get("image_scan_id")
    targets = scan.get("targets") or []
    from image_scanner.targets import discovery_roots
    roots = discovery_roots(targets)
    rows = []
    for index, root in enumerate(roots):
        mark = "☑️" if root in selected_roots else "⬜"
        rows.append([_btn(
            "%s %s" % (mark, _short(root, 34)),
            "image:roottoggle:%s:%d" % (scan_id, index),
        )])
    if roots:
        rows.append([_btn(
            ("🔍 Discover Selected (%d)") % len([r for r in roots if r in selected_roots]),
            "image:discover:%s" % scan_id,
        )])
    rows.append([_btn(
        "↩️ Back to Extracted Targets",
        "image:targets:%s:1" % scan_id,
    )])
    rows.extend(_image_nav())
    return layout.make_keyboard(rows)


def image_reports_kb(scan_id):
    # One Download entry opens the format menu; no duplicate direct formats.
    return layout.make_keyboard([
        _pair(
            _btn(
                (_emoji_get('reports.generate', '📄') + " View Image Report"),
                "image:report:%s" % scan_id,
            ),
            _btn(
                (_emoji_get('reports.download', '📥') + " Download"),
                "image:export:%s:menu" % scan_id,
            ),
        ),
        [_btn("↩️ Back to Scan Results", "image:results:%s" % scan_id)],
    ] + _image_nav())


def image_results_kb(scan):
    scan_id = scan.get("image_scan_id")
    rows = []
    for link in scan.get("links") or []:
        target = _short(link.get("target") or "-", 34)
        status = str(link.get("status") or "UNKNOWN")
        if link.get("kind") == "DISCOVERY":
            callback = "dscan:%s:menu" % link.get("reference")
            label = ("🔍 %s · %s") % (target, status)
        else:
            callback = "scanview:%s:menu" % link.get("reference")
            label = ("🖥️ %s · %s") % (target, status)
        rows.append([_btn(_short(label, 60), callback)])
    rows.append(_pair(
        _btn(
            (_emoji_get('reports.generate', '📄') + " Image Reports"),
            "image:reports:%s" % scan_id,
        ),
        _btn(
            (_emoji_get('ui.image_scan_history_8acbbe', '🗂️') + " Image Scan History"),
            "image:history",
        ),
    ))
    rows.extend(_image_nav())
    return layout.make_keyboard(rows)


def image_history_kb(rows, page, pages):
    buttons = []
    for row in rows:
        roots = row.get("root_domains") or []
        if len(roots) == 1:
            domain = "(%s)" % _short(roots[0], 34)
        elif len(roots) > 1:
            domain = "(%s + %d more)" % (_short(roots[0], 28), len(roots) - 1)
        else:
            domain = "(no public domain)"
        label = "📷 Image Scan — %s" % domain
        buttons.append([_btn(
            _short(label, 60),
            "image:open:%s" % row.get("image_scan_id"),
        )])
    if pages > 1:
        nav = []
        if page > 1:
            nav.append(_btn(
                (_emoji_get('navigation.previous', '⬅️') + " Prev"),
                "image:history:page:%d" % (page - 1),
            ))
        if page < pages:
            nav.append(_btn(
                (_emoji_get('navigation.next', '➡️') + " Next"),
                "image:history:page:%d" % (page + 1),
            ))
        if nav:
            buttons.append(nav)
        buttons.append([_btn(
            (_emoji_get('reports.generate', '📄') + " Page %d of %d") % (page, pages),
            "image:history:page:%d" % page,
        )])
    buttons.append([_btn("↩️ Back to Scan Results", "image:results")])
    buttons.extend(_image_nav())
    return layout.make_keyboard(buttons)


def image_settings_kb(settings):
    return layout.make_keyboard([
        [_btn(
            ("🌐 Address-bar pass: %s") % ("ON" if settings.get("top_region") else "OFF"),
            "image:setting:topregion",
        )],
    ] + _image_nav())
