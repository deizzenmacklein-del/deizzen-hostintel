"""User dashboard keyboards and the shared navigation controls."""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup

BACK = "↩️ Back"
BACK_SUBMENU = "↩️ Back to Submenu"
BACK_SECTION = "↩️ Back to Section"
MAIN_DASHBOARD = "🏠 Back to Main Dashboard"


def back_row():
    return [InlineKeyboardButton(BACK, callback_data="nav:back")]


def nav_row(parent_callback, parent_label=BACK_SECTION, dashboard="user:menu",
            include_back=False):
    """The two standard navigation options, plus optional Back."""
    row = []
    if include_back:
        row.append(InlineKeyboardButton(BACK, callback_data="nav:back"))
    row.append(InlineKeyboardButton(parent_label, callback_data=parent_callback))
    row.append(InlineKeyboardButton(MAIN_DASHBOARD, callback_data=dashboard))
    return row


def nav_rows(parent_callback, parent_label=BACK_SECTION, dashboard="user:menu",
             include_back=True, section_callback=None):
    """Full navigation rows for a submenu.

    ``Back`` returns to the previous screen.  The parent control returns to
    the submenu or section.  When the parent is a submenu, a separate
    ``Back to Section`` and the panel dashboard are also offered.
    """
    rows = []
    if include_back:
        rows.append(back_row())
    if section_callback:
        rows.append([
            InlineKeyboardButton(parent_label, callback_data=parent_callback),
            InlineKeyboardButton(BACK_SECTION, callback_data=section_callback),
        ])
        rows.append([InlineKeyboardButton(MAIN_DASHBOARD, callback_data=dashboard)])
    else:
        rows.append([
            InlineKeyboardButton(parent_label, callback_data=parent_callback),
            InlineKeyboardButton(MAIN_DASHBOARD, callback_data=dashboard),
        ])
    return rows


def user_main_menu(admin=False):
    """USER PANEL dashboard: every full-user area in a two-column grid."""
    rows = [
        [
            InlineKeyboardButton("🔍 Host Scanner", callback_data="user:host_scanner"),
            InlineKeyboardButton("🔍 Subdomain Discovery", callback_data="user:discovery"),
        ],
        [
            InlineKeyboardButton("🖼️ Image Scanner", callback_data="user:image"),
            InlineKeyboardButton("🌐 WebSocket Tester", callback_data="user:ws"),
        ],
        [
            InlineKeyboardButton("📄 My Reports", callback_data="user:reports"),
            InlineKeyboardButton("🗂️ Scan History", callback_data="user:history"),
        ],
        [
            InlineKeyboardButton("👤 My Account", callback_data="user:account"),
            InlineKeyboardButton("🔔 Notifications", callback_data="user:notifications"),
        ],
        [
            InlineKeyboardButton("📥 Import", callback_data="import:menu"),
            InlineKeyboardButton("❓ Help & Contact", callback_data="user:help"),
        ],
        [
            InlineKeyboardButton("⚖️ Compare Scans", callback_data="user:compare"),
            InlineKeyboardButton("📝 Send Request", callback_data="request:send"),
        ],
        [InlineKeyboardButton("🧾 My Invoices", callback_data="user:invoices")],
    ]
    if admin:
        rows.append([InlineKeyboardButton("👑 Admin Panel", callback_data="admin:menu")])
    return InlineKeyboardMarkup(rows)


def full_user_menu():
    """USER PANEL all-tools view, including the Notifications Centre.

    This is an internal view inside the USER PANEL, not a separate panel.
    """
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("🔍 Host Scanner", callback_data="user:host_scanner"),
            InlineKeyboardButton("🔍 Subdomain Discovery", callback_data="user:discovery"),
        ],
        [
            InlineKeyboardButton("🖼️ Image Scanner", callback_data="user:image"),
            InlineKeyboardButton("🌐 WebSocket Tester", callback_data="user:ws"),
        ],
        [
            InlineKeyboardButton("🗂️ My Scan History", callback_data="user:history"),
            InlineKeyboardButton("⚖️ Compare Scans", callback_data="user:compare"),
        ],
        [
            InlineKeyboardButton("📄 My Reports", callback_data="user:reports"),
            InlineKeyboardButton("👤 My Account", callback_data="user:account"),
        ],
        [
            InlineKeyboardButton("🧾 My Invoices", callback_data="user:invoices"),
            InlineKeyboardButton("🔔 Notifications Centre", callback_data="notif:MENU"),
        ],
        [
            InlineKeyboardButton("📥 Import", callback_data="import:menu"),
            InlineKeyboardButton("❓ Help & Contact", callback_data="user:help"),
        ],
        [InlineKeyboardButton("📝 Send Request", callback_data="request:send")],
        back_row(),
        [InlineKeyboardButton(BACK_SECTION, callback_data="user:usermenu"),
         InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")],
    ])


def back_to_user_menu(parent_callback="user:usermenu", parent_label=BACK_SECTION):
    return InlineKeyboardMarkup(nav_rows(parent_callback, parent_label))


def scan_mode_kb():
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("⚡ Automatic Scan", callback_data="scan:auto"),
            InlineKeyboardButton("🎛️ Custom Scan", callback_data="scan:custom"),
        ],
        [InlineKeyboardButton("📦 Bulk Scan", callback_data="scan:bulk")],
        nav_row("user:usermenu", include_back=True),
    ])


def scan_input_kb():
    return InlineKeyboardMarkup(nav_rows("user:host_scanner", include_back=True))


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
    rows.append(nav_row("user:host_scanner", include_back=True))
    return InlineKeyboardMarkup(rows)


def main_panel_kb(admin=False, approved=False):
    """Top-level entry: exactly USER PANEL and, for admins, ADMIN PANEL.

    An ordinary user sees only the User Panel.  The Admin Panel button is
    shown only to an administrator; server-side checks protect its callbacks.
    """
    if admin:
        return InlineKeyboardMarkup([[
            InlineKeyboardButton("👤 User Panel", callback_data="user:menu"),
            InlineKeyboardButton("👑 Admin Panel", callback_data="admin:menu"),
        ]])
    if approved:
        return InlineKeyboardMarkup([[
            InlineKeyboardButton("👤 User Panel", callback_data="user:menu"),
        ]])
    return InlineKeyboardMarkup([[
        InlineKeyboardButton("👤 User Panel", callback_data="user:menu"),
        InlineKeyboardButton("🔐 Request Access", callback_data="access:request"),
    ]])


def handoff_report_kb(job_id, back_callback="user:usermenu",
                      back_label=BACK_SECTION):
    """The agreed actions after a Discovery-originated host scan."""
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("🔍 Run Host Scan", callback_data=f"scanview:{job_id}:rescan")],
        [InlineKeyboardButton("📄 Full Report", callback_data=f"scanview:{job_id}:full")],
        [
            InlineKeyboardButton("📕 PDF", callback_data=f"export:{job_id}:pdf"),
            InlineKeyboardButton("📝 TXT", callback_data=f"export:{job_id}:txt"),
            InlineKeyboardButton("📗 Excel", callback_data=f"export:{job_id}:xlsx"),
        ],
        [InlineKeyboardButton(back_label, callback_data=back_callback)],
        [InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")],
    ])
