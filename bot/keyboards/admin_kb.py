"""Admin panel keyboards: ADMIN PANEL and its administrative sections."""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.keyboards.user_kb import (
    BACK, BACK_SECTION, BACK_SUBMENU, MAIN_DASHBOARD, back_row, nav_row, nav_rows,
)


def admin_main_menu():
    """ADMIN PANEL dashboard: all administrative sections and panel switch."""
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("👤 User Panel", callback_data="user:menu"),
            InlineKeyboardButton("📂 Admin Tools", callback_data="admin:full"),
        ],
        [
            InlineKeyboardButton("📊 System Overview", callback_data="admin:overview"),
            InlineKeyboardButton("👥 User Management", callback_data="admin:users"),
        ],
        [
            InlineKeyboardButton("✉️ Message Users", callback_data="admin:message"),
            InlineKeyboardButton("🧾 Invoice Management", callback_data="admin:invoices"),
        ],
        [
            InlineKeyboardButton("💳 Payment Proofs", callback_data="admin:inv:proofs"),
            InlineKeyboardButton("🗄️ Registry", callback_data="admin:registry"),
        ],
        [
            InlineKeyboardButton("🔍 Scan Management", callback_data="admin:scans"),
            InlineKeyboardButton("🛡️ Security Center", callback_data="admin:security"),
        ],
        [
            InlineKeyboardButton("👑 Administrators", callback_data="admin:admins"),
            InlineKeyboardButton("📈 Reports & Analytics", callback_data="admin:reports"),
        ],
        [
            InlineKeyboardButton("📜 Audit Logs", callback_data="admin:audit"),
            InlineKeyboardButton("💾 Backup & Recovery", callback_data="admin:backup"),
        ],
        [
            InlineKeyboardButton("🔌 Provider Health", callback_data="admin:providers"),
            InlineKeyboardButton("⚙️ System Settings", callback_data="admin:settings"),
        ],
    ])


def admin_full_menu():
    """ADMIN PANEL full view: admin sections plus user pages and the centre."""
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("👤 User Panel", callback_data="user:menu"),
            InlineKeyboardButton("👑 Admin Panel", callback_data="admin:menu"),
        ],
        [
            InlineKeyboardButton("🗂️ My Scan History", callback_data="user:history"),
            InlineKeyboardButton("⚖️ Compare Scans", callback_data="user:compare"),
        ],
        [
            InlineKeyboardButton("📄 My Reports", callback_data="user:reports"),
            InlineKeyboardButton("👤 My Account", callback_data="user:account"),
        ],
        [InlineKeyboardButton("🔔 Notifications Centre", callback_data="notif:MENU")],
        [InlineKeyboardButton("❓ Help & Commands", callback_data="user:help")],
        [
            InlineKeyboardButton("📊 System Overview", callback_data="admin:overview"),
            InlineKeyboardButton("👥 User Management", callback_data="admin:users"),
        ],
        [
            InlineKeyboardButton("✉️ Message Users", callback_data="admin:message"),
            InlineKeyboardButton("🧾 Invoice Management", callback_data="admin:invoices"),
        ],
        [
            InlineKeyboardButton("💳 Payment Proofs", callback_data="admin:inv:proofs"),
            InlineKeyboardButton("🗄️ Registry", callback_data="admin:registry"),
        ],
        [
            InlineKeyboardButton("🔍 Scan Management", callback_data="admin:scans"),
            InlineKeyboardButton("🛡️ Security Center", callback_data="admin:security"),
        ],
        [
            InlineKeyboardButton("👑 Administrators", callback_data="admin:admins"),
            InlineKeyboardButton("📈 Reports & Analytics", callback_data="admin:reports"),
        ],
        [
            InlineKeyboardButton("📜 Audit Logs", callback_data="admin:audit"),
            InlineKeyboardButton("💾 Backup & Recovery", callback_data="admin:backup"),
        ],
        [
            InlineKeyboardButton("🔌 Provider Health", callback_data="admin:providers"),
            InlineKeyboardButton("⚙️ System Settings", callback_data="admin:settings"),
        ],
        back_row(),
        [
            InlineKeyboardButton(BACK_SECTION, callback_data="admin:menu"),
            InlineKeyboardButton(MAIN_DASHBOARD, callback_data="admin:menu"),
        ],
    ])


def back_to_admin_menu(parent_callback="admin:menu", parent_label=BACK_SECTION):
    """Navigation for admin submenus: Back and return to the Admin Panel."""
    return InlineKeyboardMarkup(nav_rows(
        parent_callback, parent_label, dashboard="admin:menu",
    ))
