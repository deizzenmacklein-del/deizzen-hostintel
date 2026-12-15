"""User dashboard keyboards."""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup

BACK_SECTION = "◀️ Back to Section"
MAIN_DASHBOARD = "🏠 Back to Main Dashboard"


def nav_row(parent_callback, parent_label=BACK_SECTION):
    """The two navigation options every submenu and detail screen carries."""
    return [
        InlineKeyboardButton(parent_label, callback_data=parent_callback),
        InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu"),
    ]


def user_main_menu():
    """User panel: four intelligence tools in a two-column grid."""
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("🔍 Host Scanner", callback_data="user:host_scanner"),
            InlineKeyboardButton("🖼️ Image Scanner", callback_data="user:image"),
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
        [InlineKeyboardButton("❓ Help & Commands", callback_data="user:help")],
        [InlineKeyboardButton("📝 Send Request", callback_data="request:send")],
        [InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")],
    ])


def back_to_user_menu(parent_callback="user:usermenu", parent_label=BACK_SECTION):
    return InlineKeyboardMarkup([nav_row(parent_callback, parent_label)])


def scan_mode_kb():
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("⚡ Automatic Scan", callback_data="scan:auto"),
            InlineKeyboardButton("🎛️ Custom Scan", callback_data="scan:custom"),
        ],
        [InlineKeyboardButton("📦 Bulk Scan", callback_data="scan:bulk")],
        [InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")],
    ])


def scan_input_kb():
    return InlineKeyboardMarkup([nav_row("user:host_scanner")])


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
    rows.append(nav_row("user:host_scanner"))
    return InlineKeyboardMarkup(rows)


def main_panel_kb(admin=False, approved=False):
    """Top-level dashboard: two main buttons side by side.

    Only an administrator receives the Admin Panel button.  An ordinary user
    sees the User Panel and the non-administrative full menu.
    """
    row = [InlineKeyboardButton("👤 User Panel", callback_data="user:menu")]
    if admin:
        row.append(InlineKeyboardButton("👑 Admin Control Center", callback_data="admin:menu"))
    elif approved:
        row.append(InlineKeyboardButton("📂 Full User Menu", callback_data="user:usermenu"))
    else:
        row.append(InlineKeyboardButton("🔐 Request Access", callback_data="access:request"))
    return InlineKeyboardMarkup([row])


def handoff_report_kb(job_id, back_callback="user:usermenu",
                      back_label="◀️ Back to Discovery Session"):
    """The only actions offered after a Discovery-originated host scan.

    The normal Host Scanner technical submenu is deliberately absent: the
    report is a handoff result, and its detailed evidence is available through
    Full Report and the downloadable files.
    """
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("🔄 Rescan", callback_data=f"scanview:{job_id}:rescan")],
        [InlineKeyboardButton("📄 Full Report", callback_data=f"scanview:{job_id}:full")],
        [
            InlineKeyboardButton("📕 PDF", callback_data=f"export:{job_id}:pdf"),
            InlineKeyboardButton("📝 TXT", callback_data=f"export:{job_id}:txt"),
        ],
        [InlineKeyboardButton(back_label, callback_data=back_callback)],
        [InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")],
    ])
