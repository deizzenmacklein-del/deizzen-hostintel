"""Inline keyboards for the Image Scanner."""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.keyboards.user_kb import (
    BACK, BACK_SECTION, BACK_SUBMENU, MAIN_DASHBOARD, back_row, nav_row, nav_rows,
)


def image_menu_kb():
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("📤 Upload Image", callback_data="image:upload"),
            InlineKeyboardButton("⚡ Automatic Image Scan", callback_data="image:auto"),
        ],
        [
            InlineKeyboardButton("🎯 Extracted Targets", callback_data="image:latest"),
            InlineKeyboardButton("🖥️ Host Scanner", callback_data="image:host_scanner"),
        ],
        [
            InlineKeyboardButton("🔎 Subdomain Discovery", callback_data="image:discovery"),
            InlineKeyboardButton("📊 Scan Results", callback_data="image:results"),
        ],
        [
            InlineKeyboardButton("📄 Image Reports", callback_data="image:reports"),
            InlineKeyboardButton("🗂️ Image Scan History", callback_data="image:history"),
        ],
        [
            InlineKeyboardButton("⚙️ Scanner Settings", callback_data="image:settings"),
            InlineKeyboardButton("❌ Cancel Current Scan", callback_data="image:cancel"),
        ],
        nav_row("user:usermenu", include_back=True),
    ])


def image_upload_kb():
    return InlineKeyboardMarkup([nav_row("user:image", include_back=True)])


def image_processing_kb(scan_id):
    return InlineKeyboardMarkup([[
        InlineKeyboardButton(
            "❌ Cancel Image Scan", callback_data="image:cancel:%s" % scan_id,
        ),
    ]])


def image_cancelled_kb():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("🖼️ Upload Another", callback_data="image:upload")],
        nav_row("user:image", include_back=True),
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
                "🎯 Extracted Targets", callback_data="image:targets:%s:1" % scan_id,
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
            InlineKeyboardButton(
                "📊 CSV", callback_data="image:export:%s:csv" % scan_id,
            ),
            InlineKeyboardButton(
                "📗 Excel", callback_data="image:export:%s:xlsx" % scan_id,
            ),
        ])
    else:
        rows.append([InlineKeyboardButton(
            "🖼️ Upload Another", callback_data="image:upload",
        )])
    rows.append([InlineKeyboardButton("📜 Image Scan History", callback_data="image:history")])
    rows.append(nav_row("user:image", include_back=True))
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
                "➡️ Next", callback_data="image:targets:%s:%d" % (scan_id, page + 1),
            ))
        rows.append(nav)
    if targets:
        selected = [item for item in targets if item.get("selected")]
        rows.append([
            InlineKeyboardButton(
                "🔍 Scan Selected (%d)" % len(selected),
                callback_data="image:scanselected:%s" % scan_id,
            ),
            InlineKeyboardButton(
                "🔎 Scan All (%d)" % len(targets),
                callback_data="image:scanall:%s" % scan_id,
            ),
        ])
        rows.append([
            InlineKeyboardButton(
                "☑️ Select All", callback_data="image:selectall:%s" % scan_id,
            ),
            InlineKeyboardButton(
                "❌ Clear Selection", callback_data="image:clearselection:%s" % scan_id,
            ),
        ])
        rows.append([InlineKeyboardButton(
            "🔎 Discover Subdomains", callback_data="image:roots:%s" % scan_id,
        )])
    rows.extend(nav_rows(
        "image:open:%s" % scan_id, BACK_SUBMENU, include_back=True,
        section_callback="user:image",
    ))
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
    rows.extend(nav_rows(
        "image:targets:%s:1" % scan_id, BACK_SUBMENU, include_back=True,
        section_callback="user:image",
    ))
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
    rows.extend(nav_rows(
        "image:open:%s" % scan_id, BACK_SUBMENU, include_back=True,
        section_callback="user:image",
    ))
    return InlineKeyboardMarkup(rows)


def image_reports_kb(scan_id):
    return InlineKeyboardMarkup([
        [InlineKeyboardButton(
            "📄 View Image Report", callback_data="image:report:%s" % scan_id,
        )],
        [
            InlineKeyboardButton("📕 PDF", callback_data="image:export:%s:pdf" % scan_id),
            InlineKeyboardButton("📝 TXT", callback_data="image:export:%s:txt" % scan_id),
            InlineKeyboardButton("📊 CSV", callback_data="image:export:%s:csv" % scan_id),
            InlineKeyboardButton("📗 Excel", callback_data="image:export:%s:xlsx" % scan_id),
        ],
    ] + nav_rows(
        "image:open:%s" % scan_id, BACK_SUBMENU, include_back=True,
        section_callback="user:image",
    ))


def image_results_kb(scan):
    scan_id = scan.get("image_scan_id")
    rows = []
    for link in scan.get("links") or []:
        if link.get("kind") == "DISCOVERY":
            callback = "dscan:%s:menu" % link.get("reference")
            label = "🔎 %s · %s" % (link.get("target") or "-", link.get("status"))
        else:
            callback = "scanview:%s:menu" % link.get("reference")
            label = "🖥️ %s · %s" % (link.get("target") or "-", link.get("status"))
        rows.append([InlineKeyboardButton(label[:60], callback_data=callback)])
    rows.append([InlineKeyboardButton(
        "🎯 Extracted Targets", callback_data="image:targets:%s:1" % scan_id,
    )])
    rows.extend(nav_rows(
        "image:open:%s" % scan_id, BACK_SUBMENU, include_back=True,
        section_callback="user:image",
    ))
    return InlineKeyboardMarkup(rows)


def image_history_kb(rows, page, pages):
    buttons = []
    for row in rows:
        roots = row.get("root_domains") or []
        name = str(row.get("filename") or row.get("image_scan_id") or "image")
        if roots:
            domain = roots[0] + (" +%d more" % (len(roots) - 1) if len(roots) > 1 else "")
            label = "🖼️ %s (%s)" % (name, domain)
        else:
            label = "🖼️ %s" % name
        buttons.append([InlineKeyboardButton(
            label[:60],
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
                "➡️ Next", callback_data="image:history:page:%d" % (page + 1),
            ))
        buttons.append(nav)
    buttons.append(nav_row("user:image", include_back=True))
    return InlineKeyboardMarkup(buttons)


def image_settings_kb(settings):
    return InlineKeyboardMarkup([
        [InlineKeyboardButton(
            "🌐 Address-bar pass: %s" % ("ON" if settings.get("top_region") else "OFF"),
            callback_data="image:setting:topregion",
        )],
        nav_row("user:image", include_back=True),
    ])
