"""Inline keyboards for the Image Scanner."""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.keyboards.user_kb import MAIN_DASHBOARD, nav_row


def image_menu_kb():
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("🖼️ Upload Image", callback_data="image:upload"),
            InlineKeyboardButton("🔍 Scan Automatically", callback_data="image:auto"),
        ],
        [
            InlineKeyboardButton("🖥️ Host Scanner", callback_data="image:host_scanner"),
            InlineKeyboardButton("🔎 Subdomain Discovery", callback_data="image:discovery"),
        ],
        [
            InlineKeyboardButton("🎯 Extracted Hosts", callback_data="image:latest"),
            InlineKeyboardButton("📊 Scan Results", callback_data="image:results"),
        ],
        [
            InlineKeyboardButton("📜 Image Scan History", callback_data="image:history"),
            InlineKeyboardButton("⚙️ Scanner Settings", callback_data="image:settings"),
        ],
        [InlineKeyboardButton("❌ Cancel Current Scan", callback_data="image:cancel")],
        [InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")],
    ])


def image_upload_kb():
    return InlineKeyboardMarkup([nav_row("user:image")])


def image_processing_kb(scan_id):
    return InlineKeyboardMarkup([[
        InlineKeyboardButton(
            "❌ Cancel Image Scan", callback_data="image:cancel:%s" % scan_id,
        ),
    ]])


def image_cancelled_kb():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("🖼️ Upload Another", callback_data="image:upload")],
        [InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")],
    ])


def image_result_kb(scan):
    scan_id = scan.get("image_scan_id")
    targets = scan.get("targets") or []
    selected = [item for item in targets if item.get("selected")]
    rows = []
    if targets:
        rows.append([
            InlineKeyboardButton(
                "🖥️ Scan Selected (%d)" % len(selected),
                callback_data="image:scanselected:%s" % scan_id,
            ),
            InlineKeyboardButton(
                "🖥️ Scan All", callback_data="image:scanall:%s" % scan_id,
            ),
        ])
        rows.append([InlineKeyboardButton(
            "🔎 Discover Subdomains", callback_data="image:roots:%s" % scan_id,
        )])
        rows.append([
            InlineKeyboardButton(
                "🎯 Extracted Hosts", callback_data="image:targets:%s:1" % scan_id,
            ),
            InlineKeyboardButton(
                "📄 Image Report", callback_data="image:report:%s" % scan_id,
            ),
        ])
        rows.append([
            InlineKeyboardButton(
                "📕 PDF", callback_data="image:export:%s:pdf" % scan_id,
            ),
            InlineKeyboardButton(
                "📝 TXT", callback_data="image:export:%s:txt" % scan_id,
            ),
        ])
    else:
        rows.append([InlineKeyboardButton(
            "🖼️ Upload Another", callback_data="image:upload",
        )])
    rows.append([InlineKeyboardButton("📜 Image Scan History", callback_data="image:history")])
    rows.append(nav_row("user:image"))
    return InlineKeyboardMarkup(rows)


def image_targets_kb(scan, page=1, per_page=8):
    scan_id = scan.get("image_scan_id")
    targets = scan.get("targets") or []
    total = max(1, (len(targets) + per_page - 1) // per_page)
    page = min(max(1, int(page or 1)), total)
    start = (page - 1) * per_page
    shown = targets[start:start + per_page]
    rows = []
    for i in range(0, len(shown), 2):
        pair = []
        for item in shown[i:i + 2]:
            mark = "☑️" if item.get("selected") else "⬜"
            host = str(item.get("normalized") or "")
            pair.append(InlineKeyboardButton(
                "%s %s. %s" % (mark, item.get("target_number"), host[:22]),
                callback_data="image:toggle:%s:%s:%d" % (scan_id, item.get("target_number"), page),
            ))
        rows.append(pair)

    def _number_button(item):
        return InlineKeyboardButton(
            "🔎 %s" % str(item.get("normalized") or "")[:28],
            callback_data="image:target:%s:%s" % (scan_id, item.get("target_number")),
        )

    for i in range(0, len(shown), 2):
        rows.append([_number_button(item) for item in shown[i:i + 2]])
    if total > 1:
        nav = []
        if page > 1:
            nav.append(InlineKeyboardButton(
                "⬅️ Prev", callback_data="image:targets:%s:%d" % (scan_id, page - 1),
            ))
        nav.append(InlineKeyboardButton(
            "%d/%d" % (page, total), callback_data="image:targets:%s:%d" % (scan_id, page),
        ))
        if page < total:
            nav.append(InlineKeyboardButton(
                "Next ➡️", callback_data="image:targets:%s:%d" % (scan_id, page + 1),
            ))
        rows.append(nav)
    if targets:
        rows.append([
            InlineKeyboardButton(
                "🖥️ Scan Selected",
                callback_data="image:scanselected:%s" % scan_id,
            ),
            InlineKeyboardButton(
                "🖥️ Scan All", callback_data="image:scanall:%s" % scan_id,
            ),
        ])
    rows.append(nav_row("image:open:%s" % scan_id))
    return InlineKeyboardMarkup(rows)


def image_target_kb(scan, item):
    scan_id = scan.get("image_scan_id")
    number = item.get("target_number")
    rows = [
        [InlineKeyboardButton(
            "🖥️ Scan this Host",
            callback_data="image:scanone:%s:%s" % (scan_id, number),
        )],
        [InlineKeyboardButton(
            "☑️ Selected" if item.get("selected") else "⬜ Select",
            callback_data="image:toggle:%s:%s" % (scan_id, number),
        )],
    ]
    if item.get("root_domain") and "LOCAL" not in str(item.get("classification") or ""):
        rows.append([InlineKeyboardButton(
            "🔎 Discover %s" % str(item.get("root_domain"))[:26],
            callback_data="image:discoverone:%s:%s" % (scan_id, number),
        )])
    rows.append(nav_row("image:targets:%s:1" % scan_id))
    return InlineKeyboardMarkup(rows)


def image_roots_kb(scan, selected_roots):
    scan_id = scan.get("image_scan_id")
    targets = scan.get("targets") or []
    from image_scanner.targets import discovery_roots
    roots = discovery_roots(targets)
    rows = []
    for index, root in enumerate(roots):
        mark = "☑️" if root in selected_roots else "⬜"
        rows.append([InlineKeyboardButton(
            "%s %s" % (mark, root[:34]),
            callback_data="image:roottoggle:%s:%d" % (scan_id, index),
        )])
    if roots:
        rows.append([InlineKeyboardButton(
            "🔎 Discover Selected (%d)" % len([r for r in roots if r in selected_roots]),
            callback_data="image:discover:%s" % scan_id,
        )])
    rows.append(nav_row("image:open:%s" % scan_id))
    return InlineKeyboardMarkup(rows)


def image_history_kb(rows, page, pages):
    buttons = []
    for row in rows:
        buttons.append([InlineKeyboardButton(
            "🖼️ %s · %s" % (row.get("image_scan_id"), str(row.get("filename") or "image")[:24]),
            callback_data="image:open:%s" % row.get("image_scan_id"),
        )])
    if pages > 1:
        nav = []
        if page > 1:
            nav.append(InlineKeyboardButton(
                "⬅️ Prev", callback_data="image:history:page:%d" % (page - 1),
            ))
        nav.append(InlineKeyboardButton(
            "%d/%d" % (page, pages), callback_data="image:history:page:%d" % page,
        ))
        if page < pages:
            nav.append(InlineKeyboardButton(
                "Next ➡️", callback_data="image:history:page:%d" % (page + 1),
            ))
        buttons.append(nav)
    buttons.append(nav_row("user:image"))
    return InlineKeyboardMarkup(buttons)


def image_settings_kb(settings):
    return InlineKeyboardMarkup([
        [InlineKeyboardButton(
            "Address-bar pass: %s" % ("ON" if settings.get("top_region") else "OFF"),
            callback_data="image:setting:topregion",
        )],
        nav_row("user:image"),
    ])
