"""Inline keyboards for the Image Scanner."""
from bot.ui.emoji import get as _emoji_get
from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.keyboards.user_kb import (
    BACK, BACK_SECTION, BACK_SUBMENU, MAIN_DASHBOARD, back_row, nav_row, nav_rows,
)


def image_menu_kb():
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton((_emoji_get('ui.upload_image_71d33b', '📤') + " Upload Image"), callback_data="image:upload"),
            InlineKeyboardButton((_emoji_get('ui.automatic_image_scan_b5eef2', '⚡') + " Automatic Image Scan"), callback_data="image:auto"),
        ],
        [
            InlineKeyboardButton((_emoji_get('ui.extracted_targets_63a043', '🎯') + " Extracted Targets"), callback_data="image:latest"),
            InlineKeyboardButton((_emoji_get('ui.host_scanner_300557', '🖥️') + " Host Scanner"), callback_data="image:host_scanner"),
        ],
        [
            InlineKeyboardButton((_emoji_get('ui.subdomain_discovery_d83260', '🔎') + " Subdomain Discovery"), callback_data="image:discovery"),
            InlineKeyboardButton((_emoji_get('ui.scan_results_4b0589', '📊') + " Scan Results"), callback_data="image:results"),
        ],
        [
            InlineKeyboardButton((_emoji_get('reports.generate', '📄') + " Image Reports"), callback_data="image:reports"),
            InlineKeyboardButton((_emoji_get('ui.image_scan_history_8acbbe', '🗂️') + " Image Scan History"), callback_data="image:history"),
        ],
        [
            InlineKeyboardButton((_emoji_get('ui.scanner_settings_57c9a4', '⚙️') + " Scanner Settings"), callback_data="image:settings"),
            InlineKeyboardButton((_emoji_get('navigation.cancel', '❌') + " Cancel Current Scan"), callback_data="image:cancel"),
        ],
        nav_row("user:usermenu", include_back=True),
    ])


def image_upload_kb():
    return InlineKeyboardMarkup([nav_row("user:image", include_back=True)])


def image_processing_kb(scan_id):
    return InlineKeyboardMarkup([[
        InlineKeyboardButton(
            (_emoji_get('navigation.cancel', '❌') + " Cancel Image Scan"), callback_data="image:cancel:%s" % scan_id,
        ),
    ]])


def image_cancelled_kb():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton((_emoji_get('ui.upload_another_fb648a', '🖼️') + " Upload Another"), callback_data="image:upload")],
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
                (_emoji_get('ui.scan_selected_71ba1e', '🖥️') + " Scan Selected (%d)") % len(selected),
                callback_data="image:scanselected:%s" % scan_id,
            ),
            InlineKeyboardButton(
                (_emoji_get('ui.scan_all_7f5490', '🖥️') + " Scan All"), callback_data="image:scanall:%s" % scan_id,
            ),
        ])
        rows.append([InlineKeyboardButton(
            (_emoji_get('ui.discover_subdomains_56e0f1', '🔎') + " Discover Subdomains"), callback_data="image:roots:%s" % scan_id,
        )])
        rows.append([
            InlineKeyboardButton(
                (_emoji_get('ui.extracted_targets_63a043', '🎯') + " Extracted Targets"), callback_data="image:targets:%s:1" % scan_id,
            ),
            InlineKeyboardButton(
                (_emoji_get('reports.generate', '📄') + " Image Report"), callback_data="image:report:%s" % scan_id,
            ),
        ])
        rows.append([
            InlineKeyboardButton(
                (_emoji_get('ui.pdf_661174', '📕') + " PDF"), callback_data="image:export:%s:pdf" % scan_id,
            ),
            InlineKeyboardButton(
                (_emoji_get('reports.txt', '📝') + " TXT"), callback_data="image:export:%s:txt" % scan_id,
            ),
            InlineKeyboardButton(
                (_emoji_get('reports.csv', '📊') + " CSV"), callback_data="image:export:%s:csv" % scan_id,
            ),
            InlineKeyboardButton(
                (_emoji_get('ui.excel_11eb15', '📗') + " Excel"), callback_data="image:export:%s:xlsx" % scan_id,
            ),
        ])
    else:
        rows.append([InlineKeyboardButton(
            (_emoji_get('ui.upload_another_fb648a', '🖼️') + " Upload Another"), callback_data="image:upload",
        )])
    rows.append([InlineKeyboardButton((_emoji_get('ui.image_scan_history_c5b818', '📜') + " Image Scan History"), callback_data="image:history")])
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
            mark = (_emoji_get('ui.glyph_ballot_box_with_check_b07bbb', '☑️')) if item.get("selected") else (_emoji_get('ui.glyph_white_large_square_5495b3', '⬜'))
            host = str(item.get("normalized") or "")
            pair.append(InlineKeyboardButton(
                "%s %s. %s" % (mark, item.get("target_number"), host[:22]),
                callback_data="image:toggle:%s:%s:%d" % (scan_id, item.get("target_number"), page),
            ))
        rows.append(pair)

    def _number_button(item):
        return InlineKeyboardButton(
            (_emoji_get('ui.glyph_right_pointing_magnifying_glass_032312', '🔎') + " %s") % str(item.get("normalized") or "")[:28],
            callback_data="image:target:%s:%s" % (scan_id, item.get("target_number")),
        )

    for i in range(0, len(shown), 2):
        rows.append([_number_button(item) for item in shown[i:i + 2]])
    if total > 1:
        nav = []
        if page > 1:
            nav.append(InlineKeyboardButton(
                (_emoji_get('navigation.previous', '⬅️') + " Prev"), callback_data="image:targets:%s:%d" % (scan_id, page - 1),
            ))
        nav.append(InlineKeyboardButton(
            "%d/%d" % (page, total), callback_data="image:targets:%s:%d" % (scan_id, page),
        ))
        if page < total:
            nav.append(InlineKeyboardButton(
                (_emoji_get('navigation.next', '➡️') + " Next"), callback_data="image:targets:%s:%d" % (scan_id, page + 1),
            ))
        rows.append(nav)
    if targets:
        selected = [item for item in targets if item.get("selected")]
        rows.append([
            InlineKeyboardButton(
                (_emoji_get('ui.scan_selected_cb2b6c', '🔍') + " Scan Selected (%d)") % len(selected),
                callback_data="image:scanselected:%s" % scan_id,
            ),
            InlineKeyboardButton(
                (_emoji_get('ui.scan_all_d9168b', '🔎') + " Scan All (%d)") % len(targets),
                callback_data="image:scanall:%s" % scan_id,
            ),
        ])
        rows.append([
            InlineKeyboardButton(
                (_emoji_get('ui.select_all_f9f98a', '☑️') + " Select All"), callback_data="image:selectall:%s" % scan_id,
            ),
            InlineKeyboardButton(
                (_emoji_get('ui.clear_selection_4dcda5', '❌') + " Clear Selection"), callback_data="image:clearselection:%s" % scan_id,
            ),
        ])
        rows.append([InlineKeyboardButton(
            (_emoji_get('ui.discover_subdomains_56e0f1', '🔎') + " Discover Subdomains"), callback_data="image:roots:%s" % scan_id,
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
            (_emoji_get('ui.scan_this_host_6ff5fa', '🖥️') + " Scan this Host"),
            callback_data="image:scanone:%s:%s" % (scan_id, number),
        )],
        [InlineKeyboardButton(
            (_emoji_get('ui.selected_329471', '☑️') + " Selected") if item.get("selected") else (_emoji_get('ui.select_b4ba8d', '⬜') + " Select"),
            callback_data="image:toggle:%s:%s" % (scan_id, number),
        )],
    ]
    if item.get("root_domain") and "LOCAL" not in str(item.get("classification") or ""):
        rows.append([InlineKeyboardButton(
            (_emoji_get('ui.discover_e6b846', '🔎') + " Discover %s") % str(item.get("root_domain"))[:26],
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
        mark = (_emoji_get('ui.glyph_ballot_box_with_check_b07bbb', '☑️')) if root in selected_roots else (_emoji_get('ui.glyph_white_large_square_5495b3', '⬜'))
        rows.append([InlineKeyboardButton(
            "%s %s" % (mark, root[:34]),
            callback_data="image:roottoggle:%s:%d" % (scan_id, index),
        )])
    if roots:
        rows.append([InlineKeyboardButton(
            (_emoji_get('ui.discover_selected_ceea33', '🔎') + " Discover Selected (%d)") % len([r for r in roots if r in selected_roots]),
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
            (_emoji_get('reports.generate', '📄') + " View Image Report"), callback_data="image:report:%s" % scan_id,
        )],
        [
            InlineKeyboardButton((_emoji_get('ui.pdf_661174', '📕') + " PDF"), callback_data="image:export:%s:pdf" % scan_id),
            InlineKeyboardButton((_emoji_get('reports.txt', '📝') + " TXT"), callback_data="image:export:%s:txt" % scan_id),
            InlineKeyboardButton((_emoji_get('reports.csv', '📊') + " CSV"), callback_data="image:export:%s:csv" % scan_id),
            InlineKeyboardButton((_emoji_get('ui.excel_11eb15', '📗') + " Excel"), callback_data="image:export:%s:xlsx" % scan_id),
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
            label = (_emoji_get('ui.label_0a936c', '🔎') + " %s · %s") % (link.get("target") or "-", link.get("status"))
        else:
            callback = "scanview:%s:menu" % link.get("reference")
            label = (_emoji_get('ui.label_260375', '🖥️') + " %s · %s") % (link.get("target") or "-", link.get("status"))
        rows.append([InlineKeyboardButton(label[:60], callback_data=callback)])
    rows.append([InlineKeyboardButton(
        (_emoji_get('ui.extracted_targets_63a043', '🎯') + " Extracted Targets"), callback_data="image:targets:%s:1" % scan_id,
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
            label = (_emoji_get('ui.label_85614e', '🖼️') + " %s (%s)") % (name, domain)
        else:
            label = (_emoji_get('ui.glyph_frame_with_picture_91a642', '🖼️') + " %s") % name
        buttons.append([InlineKeyboardButton(
            label[:60],
            callback_data="image:open:%s" % row.get("image_scan_id"),
        )])
    if pages > 1:
        nav = []
        if page > 1:
            nav.append(InlineKeyboardButton(
                (_emoji_get('navigation.previous', '⬅️') + " Prev"), callback_data="image:history:page:%d" % (page - 1),
            ))
        nav.append(InlineKeyboardButton(
            "%d/%d" % (page, pages), callback_data="image:history:page:%d" % page,
        ))
        if page < pages:
            nav.append(InlineKeyboardButton(
                (_emoji_get('navigation.next', '➡️') + " Next"), callback_data="image:history:page:%d" % (page + 1),
            ))
        buttons.append(nav)
    buttons.append(nav_row("user:image", include_back=True))
    return InlineKeyboardMarkup(buttons)


def image_settings_kb(settings):
    return InlineKeyboardMarkup([
        [InlineKeyboardButton(
            (_emoji_get('ui.address_bar_pass_89d035', '🌐') + " Address-bar pass: %s") % ("ON" if settings.get("top_region") else "OFF"),
            callback_data="image:setting:topregion",
        )],
        nav_row("user:image", include_back=True),
    ])
