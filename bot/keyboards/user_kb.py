"""User dashboard keyboards."""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup


def user_main_menu():
    """User panel: four intelligence tools in a two-column grid."""
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("🔍 Host Scanner", callback_data="user:host_scanner"),
            InlineKeyboardButton("🛰️ SNI Analyzer", callback_data="user:sni"),
        ],
        [
            InlineKeyboardButton("🌐 WebSocket Tester", callback_data="user:ws"),
            InlineKeyboardButton("🔍 Subdomain Discovery", callback_data="user:discovery"),
        ],
        [InlineKeyboardButton("📂 Full User Menu", callback_data="user:usermenu")],
    ])


def full_user_menu():
    """Pages that sit behind the Full User Menu button."""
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
        [InlineKeyboardButton("🖼️ Image Scanner · UNVERIFIED", callback_data="user:image")],
        [InlineKeyboardButton("❓ Help & Commands", callback_data="user:help")],
        [InlineKeyboardButton("📝 Send Request", callback_data="request:send")],
        [InlineKeyboardButton("⬅️ Back to Dashboard", callback_data="user:menu")],
    ])


def back_to_user_menu():
    return InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back to Dashboard", callback_data="user:menu")]])


def scan_mode_kb():
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("⚡ Automatic Scan", callback_data="scan:auto"),
            InlineKeyboardButton("🎛️ Custom Scan", callback_data="scan:custom"),
        ],
        [InlineKeyboardButton("📦 Bulk Scan", callback_data="scan:bulk")],
        [InlineKeyboardButton("⬅️ Back to Dashboard", callback_data="user:menu")],
    ])


def scan_input_kb():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("⬅️ Back to Scanner", callback_data="user:host_scanner")],
        [InlineKeyboardButton("⬅️ Back to Dashboard", callback_data="user:menu")],
    ])


def scan_running_kb(job_id, kind="host"):
    """Cancel button shown while a scan runs."""
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("❌ Cancel Scan", callback_data=f"scan_cancel:{job_id}:{kind}")],
    ])


def custom_scan_categories_kb(selected=None):
    selected = selected or set()
    cats = [
        ("🧭 DNS Intelligence", "dns"),
        ("🌐 HTTP Analysis", "http"),
        ("🌍 IP & Hosting", "ip"),
        ("🖥️ Server Identification", "server"),
        ("🔍 Subdomain Discovery", "subdomains"),
        ("🚪 Ports & Services", "ports"),
    ]
    rows = []
    for i in range(0, len(cats), 2):
        row = []
        for label, key in cats[i:i + 2]:
            mark = "✅ " if key in selected else ""
            row.append(InlineKeyboardButton(f"{mark}{label}", callback_data=f"scan:cat:{key}"))
        rows.append(row)
    rows.append([InlineKeyboardButton("🔄 Run Custom Scan", callback_data="scan:custom:run")])
    rows.append([InlineKeyboardButton("⬅️ Back to Scanner", callback_data="user:host_scanner")])
    return InlineKeyboardMarkup(rows)


def main_panel_kb(admin=False, approved=False):
    """Top-level dashboard: two main buttons side by side."""
    row = [InlineKeyboardButton("👤 User Panel", callback_data="user:menu")]
    if admin:
        row.append(InlineKeyboardButton("👑 Admin Panel", callback_data="admin:menu"))
    elif approved:
        row.append(InlineKeyboardButton("📂 Full Menu", callback_data="user:usermenu"))
    else:
        row.append(InlineKeyboardButton("🔐 Request Access", callback_data="access:request"))
    return InlineKeyboardMarkup([row])
