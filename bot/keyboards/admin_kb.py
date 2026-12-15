"""Admin dashboard keyboards."""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.keyboards.user_kb import BACK_SECTION, MAIN_DASHBOARD


def admin_main_menu():
    """Admin control panel: four intelligence tools plus the full menu."""
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("🔍 Host Scanner", callback_data="user:host_scanner"),
            InlineKeyboardButton("🖼️ Image Scanner", callback_data="user:image"),
        ],
        [
            InlineKeyboardButton("🌐 WebSocket Tester", callback_data="user:ws"),
            InlineKeyboardButton("🔍 Subdomain Discovery", callback_data="user:discovery"),
        ],
        [InlineKeyboardButton("📂 Full User Menu", callback_data="admin:full")],
    ])


def admin_full_menu():
    """Full menu: user pages and admin sections, kept out of the panel."""
    return InlineKeyboardMarkup([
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
            InlineKeyboardButton("🗄️ Registry", callback_data="admin:registry"),
            InlineKeyboardButton("🔍 Scan Management", callback_data="admin:scans"),
        ],
        [
            InlineKeyboardButton("🛡️ Security Center", callback_data="admin:security"),
            InlineKeyboardButton("👑 Administrators", callback_data="admin:admins"),
        ],
        [
            InlineKeyboardButton("📈 Reports & Analytics", callback_data="admin:reports"),
            InlineKeyboardButton("📜 Audit Logs", callback_data="admin:audit"),
        ],
        [
            InlineKeyboardButton("💾 Backup & Recovery", callback_data="admin:backup"),
            InlineKeyboardButton("🔌 Provider Health", callback_data="admin:providers"),
        ],
        [InlineKeyboardButton("⚙️ System Settings", callback_data="admin:settings")],
        [
            InlineKeyboardButton(BACK_SECTION, callback_data="admin:menu"),
            InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu"),
        ],
    ])


def back_to_admin_menu(parent_callback="admin:menu", parent_label=BACK_SECTION):
    return InlineKeyboardMarkup([[
        InlineKeyboardButton(parent_label, callback_data=parent_callback),
        InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu"),
    ]])
