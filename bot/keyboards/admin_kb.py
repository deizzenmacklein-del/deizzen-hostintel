"""Admin panel keyboards: normal options and the six Features sections."""
from bot.ui.emoji import get as _emoji_get
from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.ui import emoji
from bot.keyboards.user_kb import (
    BACK, BACK_SECTION, BACK_SUBMENU, MAIN_DASHBOARD, back_row, back_text,
    back_section_text, back_submenu_text, dashboard_text, nav_row, nav_rows,
)


def _btn(key, text, callback_data, fallback=(_emoji_get('ui.glyph_pushpin_dde81c', '📌'))):
    return InlineKeyboardButton(
        "%s %s" % (emoji.get(key, fallback), text), callback_data=callback_data,
    )


def admin_main_menu():
    """ADMIN PANEL dashboard: two normal options, Features and navigation."""
    return InlineKeyboardMarkup([
        [
            _btn("admin.messages", "Message Users", "admin:message", (_emoji_get('ui.glyph_envelope_3b6719', '✉️'))),
            _btn("admin.invoices", "Invoice Management", "admin:invoices", (_emoji_get('ui.glyph_receipt_633592', '🧾'))),
        ],
        [_btn("navigation.features", "Features", "admin:features", (_emoji_get('ui.glyph_jigsaw_puzzle_piece_0aa4d6', '🧩')))],
        [
            _btn("navigation.user_panel", "User Panel", "user:menu", (_emoji_get('ui.glyph_bust_in_silhouette_ec12ea', '👤'))),
            InlineKeyboardButton(dashboard_text(), callback_data="user:menu"),
        ],
    ])


def admin_features_menu():
    """FEATURES: exactly the six administrative sections."""
    return InlineKeyboardMarkup([
        [
            _btn("admin.overview", "System Overview", "admin:sec:overview", (_emoji_get('ui.glyph_bar_chart_f63294', '📊'))),
            _btn("admin.users_access", "Users & Access", "admin:sec:users", (_emoji_get('ui.glyph_busts_in_silhouette_b5848e', '👥'))),
        ],
        [
            _btn("admin.source_registry", "Source Registry", "admin:sec:sources", (_emoji_get('ui.glyph_file_cabinet_a0d1e7', '🗄️'))),
            _btn("admin.scan_operations", "Scan & Operations", "admin:sec:scans", (_emoji_get('ui.glyph_left_pointing_magnifying_glass_4019c4', '🔍'))),
        ],
        [
            _btn("admin.reporting", "Reporting & Analytics", "admin:sec:reports", (_emoji_get('ui.glyph_chart_with_upwards_trend_c69df3', '📈'))),
            _btn("admin.system", "System Administration", "admin:sec:system", (_emoji_get('ui.glyph_gear_0de6be', '⚙️'))),
        ],
        [
            InlineKeyboardButton(back_text(), callback_data="nav:back"),
            InlineKeyboardButton(back_section_text(), callback_data="admin:menu"),
        ],
        [InlineKeyboardButton(dashboard_text(), callback_data="user:menu")],
    ])


# Compatibility name for callers that imported the old builder.
def admin_sections_menu():
    return admin_features_menu()


def admin_full_menu():
    """Internal admin tools view.  Not a third panel and not the main menu."""
    return InlineKeyboardMarkup([
        [
            _btn("navigation.user_panel", "User Panel", "user:menu", (_emoji_get('ui.glyph_bust_in_silhouette_ec12ea', '👤'))),
            _btn("navigation.admin_panel", "Admin Panel", "admin:menu", (_emoji_get('ui.glyph_crown_798373', '👑'))),
        ],
        [
            _btn("admin.messages", "Message Users", "admin:message", (_emoji_get('ui.glyph_envelope_3b6719', '✉️'))),
            _btn("admin.invoices", "Invoice Management", "admin:invoices", (_emoji_get('ui.glyph_receipt_633592', '🧾'))),
        ],
        [_btn("navigation.features", "Features", "admin:features", (_emoji_get('ui.glyph_jigsaw_puzzle_piece_0aa4d6', '🧩')))],
        [
            _btn("user.history", "My Scan History", "user:history", (_emoji_get('ui.glyph_card_index_dividers_e82c39', '🗂️'))),
            _btn("user.reports", "My Reports", "user:reports", (_emoji_get('ui.glyph_page_facing_up_c898d4', '📄'))),
        ],
        [
            _btn("user.account", "My Account", "user:account", (_emoji_get('ui.glyph_bust_in_silhouette_ec12ea', '👤'))),
            InlineKeyboardButton(
                "%s Notifications Centre" % emoji.get("notifications.center", (_emoji_get('ui.glyph_bell_6093f9', '🔔'))),
                callback_data="notif:MENU",
            ),
        ],
        [_btn("user.help", "Help & Commands", "user:help", (_emoji_get('ui.glyph_black_question_mark_ornament_a7c1b8', '❓')))],
        back_row(),
        [
            InlineKeyboardButton(back_section_text(), callback_data="admin:menu"),
            InlineKeyboardButton(dashboard_text(), callback_data="user:menu"),
        ],
    ])


def feature_section_menu(section, items, parent_callback=None, parent_label=None):
    """Build one Features section submenu.

    ``items`` is a list of ``(label, callback_data)`` pairs.  Navigation is
    added consistently for every section.
    """
    parent = parent_callback or "admin:sec:%s" % section
    rows = []
    for i in range(0, len(items), 2):
        row = []
        for label, callback in items[i:i + 2]:
            row.append(InlineKeyboardButton(label, callback_data=callback))
        rows.append(row)
    rows.append([
        InlineKeyboardButton(back_text(), callback_data="nav:back"),
        InlineKeyboardButton(back_submenu_text() if parent_label is None else parent_label,
                             callback_data=parent),
    ])
    rows.append([
        InlineKeyboardButton(back_section_text(), callback_data="admin:features"),
        InlineKeyboardButton(dashboard_text(), callback_data="user:menu"),
    ])
    return InlineKeyboardMarkup(rows)


def submenu_kb(parent_callback, rows, section_callback="admin:features",
               back_callback="nav:back"):
    """Generic admin submenu keyboard with standard navigation."""
    kb = [list(row) for row in rows]
    kb.append([
        InlineKeyboardButton(back_text(), callback_data=back_callback),
        InlineKeyboardButton(back_submenu_text(), callback_data=parent_callback),
    ])
    kb.append([
        InlineKeyboardButton(back_section_text(), callback_data=section_callback),
        InlineKeyboardButton(dashboard_text(), callback_data="user:menu"),
    ])
    return InlineKeyboardMarkup(kb)


def back_to_admin_menu(parent_callback="admin:menu", parent_label=BACK_SECTION):
    """Navigation for admin submenus: Back and return to the Admin Panel."""
    return InlineKeyboardMarkup(nav_rows(
        parent_callback, parent_label, dashboard="admin:menu",
    ))


def back_to_features(parent_callback="admin:features"):
    return InlineKeyboardMarkup([
        back_row(),
        [
            InlineKeyboardButton(back_submenu_text(), callback_data=parent_callback),
            InlineKeyboardButton(back_section_text(), callback_data="admin:features"),
        ],
        [InlineKeyboardButton(dashboard_text(), callback_data="user:menu")],
    ])


def _export_callback(section, view, fmt, query=None, range_key=None):
    callback = "admin:export:%s:%s:%s" % (section, view, fmt)
    if query:
        from reports.admin_export import encode_admin_query
        callback += ":%s:%s" % (range_key or "all", encode_admin_query(query))
    elif range_key:
        callback += ":%s" % range_key
    return callback


def admin_export_items(section, view="overview", query=None, range_key=None):
    """CSV/XLSX choices for one dataset, preserving active filters."""
    return [
        ("%s Export CSV" % emoji.get("admin.export", "📤"),
         _export_callback(section, view, "csv", query=query, range_key=range_key)),
        ("%s Export XLSX" % emoji.get("reports.excel", "📊"),
         _export_callback(section, view, "xlsx", query=query, range_key=range_key)),
    ]


def admin_export_row(section, view="overview", query=None, range_key=None):
    """One row of CSV and XLSX buttons for submenu keyboards."""
    return [
        InlineKeyboardButton(text, callback_data=callback)
        for text, callback in admin_export_items(
            section, view, query=query, range_key=range_key,
        )
    ]
