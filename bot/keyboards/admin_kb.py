"""Admin dashboard keyboards."""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup


def admin_main_menu():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("System Overview", callback_data="admin:overview")],
        [InlineKeyboardButton("User Management", callback_data="admin:users")],
        [InlineKeyboardButton("Host Intelligence Registry", callback_data="admin:registry")],
        [InlineKeyboardButton("Scan Management", callback_data="admin:scans")],
        [InlineKeyboardButton("Security Center", callback_data="admin:security")],
        [InlineKeyboardButton("Administrator Management", callback_data="admin:admins")],
        [InlineKeyboardButton("Reports & Analytics", callback_data="admin:reports")],
        [InlineKeyboardButton("Audit Logs", callback_data="admin:audit")],
        [InlineKeyboardButton("Backup & Recovery", callback_data="admin:backup")],
        [InlineKeyboardButton("Provider Health", callback_data="admin:providers")],
        [InlineKeyboardButton("System Settings", callback_data="admin:settings")],
        [InlineKeyboardButton("Back to user menu", callback_data="user:menu")],
    ])


def back_to_admin_menu():
    return InlineKeyboardMarkup([[InlineKeyboardButton("Back to admin menu", callback_data="admin:menu")]])
