"""User dashboard keyboards and the shared navigation controls."""
from bot.ui.emoji import get as _emoji_get
from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.ui import emoji
from bot.keyboards import layout

BACK = (_emoji_get("navigation.back", "↩️") + ' Back')
BACK_SUBMENU = (_emoji_get("navigation.back", "↩️") + ' Back to Submenu')
BACK_SECTION = (_emoji_get("navigation.back", "↩️") + ' Back to Section')
MAIN_DASHBOARD = (_emoji_get('navigation.dashboard', '🏠') + " Back to Main Dashboard")


def back_text():
    return emoji.get("navigation.back", _emoji_get("navigation.back", "↩️")) + " Back"


def back_submenu_text():
    return emoji.get("navigation.back_submenu", _emoji_get("navigation.back", "↩️")) + " Back to Submenu"


def back_section_text():
    return emoji.get("navigation.back_section", _emoji_get("navigation.back", "↩️")) + " Back to Section"


def dashboard_text():
    return emoji.get("navigation.dashboard", (_emoji_get('ui.glyph_house_building_9e0036', '🏠'))) + " Back to Main Dashboard"


def back_row():
    return [InlineKeyboardButton(back_text(), callback_data="nav:back")]


def nav_row(parent_callback, parent_label=BACK_SECTION, dashboard="user:menu",
            include_back=False):
    """Return one navigation row with at most two buttons.

    ``include_back`` is kept for older callers: it returns Back beside the
    parent control.  New callers that need Back, the parent and the dashboard
    use :func:`nav_rows`, which puts them on separate rows.
    """
    label = parent_label
    if label == BACK_SECTION:
        label = back_section_text()
    elif label == BACK_SUBMENU:
        label = back_submenu_text()
    elif label == MAIN_DASHBOARD:
        label = dashboard_text()
    elif label == BACK:
        label = back_text()
    if include_back:
        return [
            InlineKeyboardButton(back_text(), callback_data="nav:back"),
            InlineKeyboardButton(label, callback_data=parent_callback),
        ]
    return [
        InlineKeyboardButton(label, callback_data=parent_callback),
        InlineKeyboardButton(dashboard_text(), callback_data=dashboard),
    ]


def nav_rows(parent_callback, parent_label=BACK_SECTION, dashboard="user:menu",
             include_back=True, section_callback=None):
    """Full navigation rows for a submenu.

    ``Back`` returns to the previous screen.  The parent control returns to
    the submenu or section.  When the parent is a submenu, a separate
    ``Back to Section`` and the panel dashboard are also offered.
    """
    label = parent_label
    if label == BACK_SECTION:
        label = back_section_text()
    elif label == BACK_SUBMENU:
        label = back_submenu_text()
    elif label == MAIN_DASHBOARD:
        label = dashboard_text()
    rows = []
    if include_back:
        rows.append(back_row())
    if section_callback:
        rows.append([
            InlineKeyboardButton(label, callback_data=parent_callback),
            InlineKeyboardButton(back_section_text(), callback_data=section_callback),
        ])
        rows.append([InlineKeyboardButton(dashboard_text(), callback_data=dashboard)])
    else:
        rows.append([
            InlineKeyboardButton(label, callback_data=parent_callback),
            InlineKeyboardButton(dashboard_text(), callback_data=dashboard),
        ])
    return layout.chunk_rows(rows)


def _btn(key, text, callback_data, fallback=(_emoji_get('ui.glyph_pushpin_dde81c', '📌'))):
    return InlineKeyboardButton("%s %s" % (emoji.get(key, fallback), text),
                                callback_data=callback_data)


def user_main_menu(admin=False):
    """USER PANEL dashboard: four primary tools in order and one Menu."""
    rows = [
        [
            _btn("scanner.image", "Image Scanner", "user:image", (_emoji_get('ui.glyph_frame_with_picture_91a642', '🖼️'))),
            _btn("scanner.host", "Host Scanner", "user:host_scanner", (_emoji_get('ui.glyph_globe_with_meridians_c21061', '🌐'))),
        ],
        [
            _btn("scanner.subdomain", "Subdomain Discovery", "user:discovery", (_emoji_get('ui.glyph_right_pointing_magnifying_glass_032312', '🔎'))),
            _btn("scanner.websocket", "WebSocket Tester", "user:ws", (_emoji_get('ui.glyph_electric_plug_a642b7', '🔌'))),
        ],
        [
            _btn("navigation.secondary_menu", "Menu", "user:usermenu", (_emoji_get('ui.glyph_open_file_folder_ccb8de', '📂'))),
        ],
    ]
    if admin:
        rows.append([_btn("navigation.admin_panel", "Admin Panel", "admin:menu", (_emoji_get('ui.glyph_shield_6e1910', '🛡️')))])
    return layout.make_keyboard(rows)


def full_user_menu():
    """USER PANEL secondary menu.

    My Reports lives inside My Account.  The old top-level My Reports and
    Scan History buttons are removed; Notifications opens the All list.
    """
    content = [
        _btn("user.account", "My Account", "user:account", (_emoji_get('ui.glyph_bust_in_silhouette_ec12ea', '👤'))),
        InlineKeyboardButton(
            "%s Notifications" % emoji.get("notifications.center", (_emoji_get('ui.glyph_bell_6093f9', '🔔'))),
            callback_data="notif:ALL",
        ),
        _btn("user.import", "Import", "import:menu", (_emoji_get('ui.glyph_inbox_tray_c7c7f3', '📥'))),
        _btn("user.help", "Help & Contact", "user:help", (_emoji_get('ui.glyph_black_question_mark_ornament_a7c1b8', '❓'))),
        _btn("user.request", "Send Request", "request:send", (_emoji_get('ui.glyph_memo_edc472', '📝'))),
        _btn("user.invoices", "My Invoices", "user:invoices", (_emoji_get('ui.glyph_receipt_633592', '🧾'))),
    ]
    navigation = [
        InlineKeyboardButton(back_text(), callback_data="nav:back"),
        InlineKeyboardButton(dashboard_text(), callback_data="user:menu"),
    ]
    return layout.make_keyboard(content, navigation)


def back_to_user_menu(parent_callback="user:usermenu", parent_label=BACK_SECTION):
    return layout.make_keyboard(nav_rows(parent_callback, parent_label))


def scan_mode_kb():
    content = [
        [InlineKeyboardButton((_emoji_get('ui.automatic_scan_7ef1fb', '⚡') + " Automatic Scan"), callback_data="scan:auto"),
         InlineKeyboardButton((_emoji_get('ui.custom_scan_d2b135', '🎛️') + " Custom Scan"), callback_data="scan:custom")],
        [InlineKeyboardButton((_emoji_get('ui.bulk_scan_5809a1', '📦') + " Bulk Scan"), callback_data="scan:bulk")],
    ]
    return layout.make_keyboard(content + flatten_nav("user:usermenu", BACK_SECTION, include_back=True))


def flatten_nav(parent_callback, parent_label=BACK_SECTION, dashboard="user:menu", include_back=True):
    return layout.flatten_rows(nav_rows(parent_callback, parent_label, dashboard, include_back))


def scan_input_kb():
    return layout.make_keyboard(nav_rows("user:host_scanner", BACK_SECTION, include_back=True))


def scan_running_kb(job_id, kind="host"):
    """Cancel button shown while a scan runs."""
    return layout.make_keyboard([
        InlineKeyboardButton((_emoji_get('navigation.cancel', '❌') + " Cancel Scan"), callback_data=f"scan_cancel:{job_id}:{kind}"),
    ])


def custom_scan_categories_kb(selected=None):
    selected = selected or set()
    cats = [
        ((_emoji_get('ui.dns_intelligence_83b09b', '🧭') + " DNS Intelligence"), "dns"),
        ((_emoji_get('ui.http_analysis_f7b2c1', '🌐') + " HTTP Analysis"), "http"),
        ((_emoji_get('ui.ip_hosting_f83377', '🌍') + " IP & Hosting"), "ip"),
        ((_emoji_get('ui.server_identification_ebe955', '🖥️') + " Server Identification"), "server"),
        ((_emoji_get('ui.subdomain_discovery_a4eb6d', '🔍') + " Subdomain Discovery"), "subdomains"),
        ((_emoji_get('ui.ports_services_b3a6f9', '🚪') + " Ports & Services"), "ports"),
    ]
    rows = []
    for i in range(0, len(cats), 2):
        row = []
        for label, key in cats[i:i + 2]:
            mark = (_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅') + " ") if key in selected else ""
            row.append(InlineKeyboardButton(f"{mark}{label}", callback_data=f"scan:cat:{key}"))
        rows.append(row)
    rows.append([InlineKeyboardButton((_emoji_get('ui.run_custom_scan_682d34', '🔄') + " Run Custom Scan"), callback_data="scan:custom:run")])
    rows.extend(nav_rows("user:host_scanner", BACK_SECTION, include_back=True))
    return layout.make_keyboard(rows)


def main_panel_kb(admin=False, approved=False):
    """Main Dashboard: User Panel and Admin Panel are both always visible.

    The Admin Panel button is shown to every user.  Access is enforced on the
    server for every administrator callback.
    """
    rows = [[
        _btn("navigation.user_panel", "User Panel", "user:menu", (_emoji_get('ui.glyph_bust_in_silhouette_ec12ea', '👤'))),
        _btn("navigation.admin_panel", "Admin Panel", "admin:menu", (_emoji_get('ui.glyph_shield_6e1910', '🛡️'))),
    ]]
    if not approved and not admin:
        rows.append([InlineKeyboardButton(
            "%s Request Access" % emoji.get("security.management", (_emoji_get('ui.glyph_closed_lock_with_key_0e524b', '🔐'))),
            callback_data="access:request",
        )])
    return layout.make_keyboard(rows)


def image_report_kb(job_id, image_origin=None):
    """Image-only controls below an Image Scanner host report.

    No Host Scanner technical section, Rescan, DNS/IP/server control or
    on-demand host submenu is included.  Every action returns to the Image
    Scanner workflow and every row has one or two buttons.
    """
    origin = image_origin or {}
    scan_id = origin.get("image_scan_id")
    rows = []
    if scan_id:
        rows.append([
            InlineKeyboardButton(
                (_emoji_get('ui.extracted_targets_63a043', '🎯') + " Extracted Targets"),
                callback_data=f"image:targets:{scan_id}:1",
            ),
            InlineKeyboardButton(
                (_emoji_get('ui.subdomains_cf87f0', '🔎') + " Discover Subdomains"),
                callback_data=f"image:roots:{scan_id}",
            ),
        ])
    rows.append([
        InlineKeyboardButton(
            (_emoji_get('ui.view_full_report_c9ebc9', '📄') + " View Full Report"),
            callback_data=f"scanview:{job_id}:full",
        ),
        InlineKeyboardButton(
            (_emoji_get('reports.download', '📥') + " Download Report"),
            callback_data=f"export:{job_id}:menu",
        ),
    ])
    if scan_id:
        rows.append([
            InlineKeyboardButton(
                (_emoji_get('ui.scan_results_4b0589', '📊') + " Image Scan Results"),
                callback_data=f"image:results:{scan_id}",
            ),
            InlineKeyboardButton(
                (_emoji_get('navigation.back', '↩️') + " Back to Image Scanner"),
                callback_data="user:image",
            ),
        ])
    else:
        rows.append([
            InlineKeyboardButton(
                (_emoji_get('navigation.back', '↩️') + " Back to Image Scanner"),
                callback_data="user:image",
            ),
        ])
    rows.append([InlineKeyboardButton(
        (_emoji_get('navigation.dashboard', '🏠') + " Main Dashboard"),
        callback_data="user:menu",
    )])
    return layout.make_keyboard(rows)


def handoff_report_kb(job_id, back_callback="user:usermenu",
                      back_label=BACK_SECTION):
    """The agreed actions after a Discovery-originated host scan."""
    return layout.make_keyboard([
        [InlineKeyboardButton((_emoji_get('ui.run_host_scan_7853b6', '🔍') + " Run Host Scan"), callback_data=f"scanview:{job_id}:rescan")],
        [InlineKeyboardButton((_emoji_get('reports.generate', '📄') + " Full Report"), callback_data=f"scanview:{job_id}:full")],
        [InlineKeyboardButton((_emoji_get('reports.download', '📥') + " Download"), callback_data=f"export:{job_id}:menu")],
        [InlineKeyboardButton(back_label, callback_data=back_callback)],
        [InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")],
    ])
