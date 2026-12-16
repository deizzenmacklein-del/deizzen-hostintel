"""Admin panel keyboards: normal options and the six Features sections."""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.ui import emoji
from bot.keyboards.user_kb import (
    BACK, BACK_SECTION, BACK_SUBMENU, MAIN_DASHBOARD, back_row, back_text,
    back_section_text, back_submenu_text, dashboard_text, nav_row, nav_rows,
)


def _btn(key, text, callback_data, fallback="📌"):
    return InlineKeyboardButton(
        "%s %s" % (emoji.get(key, fallback), text), callback_data=callback_data,
    )


def admin_main_menu():
    """ADMIN PANEL dashboard: two normal options, Features and navigation."""
    return InlineKeyboardMarkup([
        [
            _btn("admin.messages", "Message Users", "admin:message", "✉️"),
            _btn("admin.invoices", "Invoice Management", "admin:invoices", "🧾"),
        ],
        [_btn("navigation.features", "Features", "admin:features", "🧩")],
        [
            _btn("navigation.user_panel", "User Panel", "user:menu", "👤"),
            InlineKeyboardButton(dashboard_text(), callback_data="user:menu"),
        ],
    ])


def admin_features_menu():
    """FEATURES: exactly the six administrative sections."""
    return InlineKeyboardMarkup([
        [
            _btn("admin.overview", "System Overview", "admin:sec:overview", "📊"),
            _btn("admin.users_access", "Users & Access", "admin:sec:users", "👥"),
        ],
        [
            _btn("admin.source_registry", "Source Registry", "admin:sec:sources", "🗄️"),
            _btn("admin.scan_operations", "Scan & Operations", "admin:sec:scans", "🔍"),
        ],
        [
            _btn("admin.reporting", "Reporting & Analytics", "admin:sec:reports", "📈"),
            _btn("admin.system", "System Administration", "admin:sec:system", "⚙️"),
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
            _btn("navigation.user_panel", "User Panel", "user:menu", "👤"),
            _btn("navigation.admin_panel", "Admin Panel", "admin:menu", "👑"),
        ],
        [
            _btn("admin.messages", "Message Users", "admin:message", "✉️"),
            _btn("admin.invoices", "Invoice Management", "admin:invoices", "🧾"),
        ],
        [_btn("navigation.features", "Features", "admin:features", "🧩")],
        [
            _btn("user.history", "My Scan History", "user:history", "🗂️"),
            _btn("user.reports", "My Reports", "user:reports", "📄"),
        ],
        [
            _btn("user.account", "My Account", "user:account", "👤"),
            InlineKeyboardButton(
                "%s Notifications Centre" % emoji.get("notifications.center", "🔔"),
                callback_data="notif:MENU",
            ),
        ],
        [_btn("user.help", "Help & Commands", "user:help", "❓")],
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
