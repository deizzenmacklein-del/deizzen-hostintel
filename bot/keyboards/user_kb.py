"""User dashboard keyboards."""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup


def user_main_menu():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("Host Scanner", callback_data="user:host_scanner")],
        [InlineKeyboardButton("SNI Analyzer", callback_data="user:sni")],
        [InlineKeyboardButton("WebSocket Tester", callback_data="user:ws")],
        [InlineKeyboardButton("Host Discovery & Network Intel", callback_data="user:discovery")],
        [InlineKeyboardButton("My Scan History", callback_data="user:history")],
        [InlineKeyboardButton("Compare Scans", callback_data="user:compare")],
        [InlineKeyboardButton("My Reports", callback_data="user:reports")],
        [InlineKeyboardButton("My Account", callback_data="user:account")],
        [InlineKeyboardButton("Help & Commands", callback_data="user:help")],
    ])


def back_to_user_menu():
    return InlineKeyboardMarkup([[InlineKeyboardButton("Back to menu", callback_data="user:menu")]])


def scan_mode_kb():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("Automatic Scan", callback_data="scan:auto")],
        [InlineKeyboardButton("Custom Scan", callback_data="scan:custom")],
        [InlineKeyboardButton("Bulk Scan", callback_data="scan:bulk")],
        [InlineKeyboardButton("Back", callback_data="user:menu")],
    ])


def custom_scan_categories_kb(selected=None):
    selected = selected or set()
    cats = [
        ("DNS Intelligence", "dns"),
        ("HTTP Analysis", "http"),
        ("IP & Hosting", "ip"),
        ("Server Identification", "server"),
    ]
    rows = []
    for label, key in cats:
        mark = "✅ " if key in selected else ""
        rows.append([InlineKeyboardButton(f"{mark}{label}", callback_data=f"scan:cat:{key}")])
    rows.append([InlineKeyboardButton("Run Custom Scan", callback_data="scan:custom:run")])
    rows.append([InlineKeyboardButton("Back", callback_data="user:host_scanner")])
    return InlineKeyboardMarkup(rows)
