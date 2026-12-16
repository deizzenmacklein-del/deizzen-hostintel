"""User dashboard keyboards and the shared navigation controls."""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.ui import emoji

BACK = "↩️ Back"
BACK_SUBMENU = "↩️ Back to Submenu"
BACK_SECTION = "↩️ Back to Section"
MAIN_DASHBOARD = "🏠 Back to Main Dashboard"


def back_text():
    return emoji.get("navigation.back", "↩️") + " Back"


def back_submenu_text():
    return emoji.get("navigation.back_submenu", "↩️") + " Back to Submenu"


def back_section_text():
    return emoji.get("navigation.back_section", "↩️") + " Back to Section"


def dashboard_text():
    return emoji.get("navigation.dashboard", "🏠") + " Back to Main Dashboard"


def back_row():
    return [InlineKeyboardButton(back_text(), callback_data="nav:back")]


def nav_row(parent_callback, parent_label=BACK_SECTION, dashboard="user:menu",
            include_back=False):
    """The two standard navigation options, plus optional Back."""
    row = []
    if include_back:
        row.append(InlineKeyboardButton(back_text(), callback_data="nav:back"))
    label = parent_label
    if label == BACK_SECTION:
        label = back_section_text()
    elif label == BACK_SUBMENU:
        label = back_submenu_text()
    elif label == MAIN_DASHBOARD:
        label = dashboard_text()
    elif label == BACK:
        label = back_text()
    row.append(InlineKeyboardButton(label, callback_data=parent_callback))
    row.append(InlineKeyboardButton(dashboard_text(), callback_data=dashboard))
    return row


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
    return rows


def _btn(key, text, callback_data, fallback="📌"):
    return InlineKeyboardButton("%s %s" % (emoji.get(key, fallback), text),
                                callback_data=callback_data)


def user_main_menu(admin=False):
    """USER PANEL dashboard: four primary tools in order and one Menu."""
    rows = [
        [
            _btn("scanner.image", "Image Scanner", "user:image", "🖼️"),
            _btn("scanner.host", "Host Scanner", "user:host_scanner", "🌐"),
        ],
        [
            _btn("scanner.subdomain", "Subdomain Discovery", "user:discovery", "🔎"),
            _btn("scanner.websocket", "WebSocket Tester", "user:ws", "🔌"),
        ],
        [
            _btn("navigation.secondary_menu", "Menu", "user:usermenu", "📂"),
        ],
    ]
    if admin:
        rows.append([_btn("navigation.admin_panel", "Admin Panel", "admin:menu", "🛡️")])
    return InlineKeyboardMarkup(rows)


def full_user_menu():
    """USER PANEL secondary menu with exactly the eight required entries."""
    return InlineKeyboardMarkup([
        [
            _btn("user.reports", "My Reports", "user:reports", "📄"),
            _btn("user.history", "Scan History", "user:history", "🗂️"),
        ],
        [
            _btn("user.account", "My Account", "user:account", "👤"),
            InlineKeyboardButton(
                "%s Notifications" % emoji.get("notifications.center", "🔔"),
                callback_data="notif:MENU",
            ),
        ],
        [
            _btn("user.import", "Import", "import:menu", "📥"),
            _btn("user.help", "Help & Contact", "user:help", "❓"),
        ],
        [
            _btn("user.request", "Send Request", "request:send", "📝"),
            _btn("user.invoices", "My Invoices", "user:invoices", "🧾"),
        ],
        back_row(),
        [InlineKeyboardButton(back_section_text(), callback_data="user:menu"),
         InlineKeyboardButton(dashboard_text(), callback_data="user:menu")],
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
        nav_row("user:usermenu", BACK_SECTION, include_back=True),
    ])


def scan_input_kb():
    return InlineKeyboardMarkup(nav_rows("user:host_scanner", BACK_SECTION, include_back=True))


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
    rows.append(nav_row("user:host_scanner", BACK_SECTION, include_back=True))
    return InlineKeyboardMarkup(rows)


def main_panel_kb(admin=False, approved=False):
    """Main Dashboard: User Panel and Admin Panel are both always visible.

    The Admin Panel button is shown to every user.  Access is enforced on the
    server for every administrator callback.
    """
    rows = [[
        _btn("navigation.user_panel", "User Panel", "user:menu", "👤"),
        _btn("navigation.admin_panel", "Admin Panel", "admin:menu", "🛡️"),
    ]]
    if not approved and not admin:
        rows.append([InlineKeyboardButton(
            "%s Request Access" % emoji.get("security.management", "🔐"),
            callback_data="access:request",
        )])
    return InlineKeyboardMarkup(rows)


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
