"""Keyboards for interactive scan result navigation."""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.keyboards.user_kb import back_row, handoff_report_kb, nav_row


def _file_rows(job_id):
    return [
        InlineKeyboardButton("📕 PDF", callback_data=f"export:{job_id}:pdf"),
        InlineKeyboardButton("📝 TXT", callback_data=f"export:{job_id}:txt"),
        InlineKeyboardButton("📊 CSV", callback_data=f"export:{job_id}:csv"),
        InlineKeyboardButton("📗 Excel", callback_data=f"export:{job_id}:xlsx"),
    ]


def scan_result_menu(job_id, kind="HOST_SCAN", cancellable=False, discovery=None,
                     provider=False, dead=False):
    # A conclusively dead host has no reachable service to investigate.  Its
    # menu keeps the intelligence report and the applicable Full User Menu and
    # Subdomain Discovery actions; host/DNS/IP/server submenus stay hidden.
    if kind == "HOST_SCAN" and dead and not discovery:
        return InlineKeyboardMarkup([
            [InlineKeyboardButton("📄 Full Report", callback_data=f"scanview:{job_id}:full")],
            _file_rows(job_id),
            [InlineKeyboardButton("🔎 Subdomain Discovery", callback_data="user:discovery")],
            [InlineKeyboardButton("👥 Full User Menu", callback_data="user:usermenu")],
            back_row(),
            [InlineKeyboardButton("🏠 Back to Main Dashboard", callback_data="user:menu")],
        ])
    # A Discovery handoff is a separate workflow.  Its report offers the six
    # agreed actions only; the normal Host Scanner section menu stays out.
    if kind == "HOST_SCAN" and discovery:
        return handoff_report_kb(
            job_id,
            back_callback=discovery.get("back_callback") or "user:usermenu",
        )
    if kind == "PORT_SCAN":
        rows = [
            [
                InlineKeyboardButton("🚪 Ports & Services", callback_data=f"scanview:{job_id}:ports"),
                InlineKeyboardButton("📊 Complete Report", callback_data=f"scanview:{job_id}:full"),
            ],
            [InlineKeyboardButton("📜 View Full Report", callback_data=f"scanview:{job_id}:full")],
            _file_rows(job_id),
            back_row(),
            nav_row("user:host_scanner"),
        ]
        if cancellable:
            rows.append([InlineKeyboardButton("❌ Cancel Scan", callback_data=f"scan_cancel:{job_id}:port")])
        return InlineKeyboardMarkup(rows)
    if kind == "SNI_SCAN":
        rows = [
            [
                InlineKeyboardButton("🔐 Certificate", callback_data=f"scanview:{job_id}:tls"),
                InlineKeyboardButton("📊 Complete Report", callback_data=f"scanview:{job_id}:full"),
            ],
            [InlineKeyboardButton("📜 View Full Report", callback_data=f"scanview:{job_id}:full")],
            _file_rows(job_id),
            back_row(),
            nav_row("user:usermenu"),
        ]
        return InlineKeyboardMarkup(rows)
    if kind == "WS_TEST":
        rows = [
            [
                InlineKeyboardButton("🌐 Upgrade & TLS", callback_data=f"scanview:{job_id}:http"),
                InlineKeyboardButton("📊 Complete Report", callback_data=f"scanview:{job_id}:full"),
            ],
            [InlineKeyboardButton("📜 View Full Report", callback_data=f"scanview:{job_id}:full")],
            _file_rows(job_id),
            back_row(),
            nav_row("user:usermenu"),
        ]
        return InlineKeyboardMarkup(rows)
    rows = [
        [
            InlineKeyboardButton("🧭 DNS & Domain", callback_data=f"scanview:{job_id}:dns"),
            InlineKeyboardButton("🌍 IP & Network", callback_data=f"scanview:{job_id}:ip"),
        ],
        [
            InlineKeyboardButton("🖥️ Server & Tech", callback_data=f"scanview:{job_id}:tech"),
            InlineKeyboardButton("🌐 HTTP/HTTPS", callback_data=f"scanview:{job_id}:http"),
        ],
        [
            InlineKeyboardButton("🔐 TLS & Certificate", callback_data=f"scanview:{job_id}:tls"),
            InlineKeyboardButton("🛡️ DNSSEC", callback_data=f"scanview:{job_id}:dnssec"),
        ],
        [
            InlineKeyboardButton("🛡️ Security", callback_data=f"scanview:{job_id}:security"),
            InlineKeyboardButton("🚪 Ports & Services", callback_data=f"scanview:{job_id}:ports"),
        ],
        [
            InlineKeyboardButton("☁️ CDN & Hosting", callback_data=f"scanview:{job_id}:cdn"),
            InlineKeyboardButton("⚡ Performance", callback_data=f"scanview:{job_id}:perf"),
        ],
        [
            InlineKeyboardButton("🔍 Subdomains", callback_data=f"scanview:{job_id}:related"),
            InlineKeyboardButton("🔗 Redirects", callback_data=f"scanview:{job_id}:redirect"),
        ],
    ]
    if provider:
        rows.append([InlineKeyboardButton(
            "🏢 Hotspot Provider", callback_data=f"scanview:{job_id}:hotspot",
        )])
    rows.extend([
        [InlineKeyboardButton("🔄 Rescan", callback_data=f"scanview:{job_id}:rescan")],
        [InlineKeyboardButton("📜 View Full Report", callback_data=f"scanview:{job_id}:full")],
        _file_rows(job_id),
        back_row(),
        nav_row("user:host_scanner"),
    ])
    if cancellable:
        rows.append([InlineKeyboardButton("❌ Cancel Scan", callback_data=f"scan_cancel:{job_id}:host")])
    return InlineKeyboardMarkup(rows)


def section_nav(job_id, section, page=1, total=1, discovery=None):
    if discovery:
        return handoff_report_kb(
            job_id,
            back_callback=discovery.get("back_callback") or "user:usermenu",
        )
    rows = []
    nav = []
    if total and total > 1:
        if page > 1:
            nav.append(InlineKeyboardButton("⬅️ Prev", callback_data=f"scanview:{job_id}:{section}:{page-1}"))
        nav.append(InlineKeyboardButton(f"{page}/{total}", callback_data=f"scanview:{job_id}:{section}:{page}"))
        if page < total:
            nav.append(InlineKeyboardButton("➡️ Next", callback_data=f"scanview:{job_id}:{section}:{page+1}"))
    if nav:
        rows.append(nav)
    rows.append([InlineKeyboardButton("📜 View Full Report", callback_data=f"scanview:{job_id}:full")])
    rows.extend(back_row() for _ in (0,))
    rows.append(nav_row(f"scanview:{job_id}:menu"))
    return InlineKeyboardMarkup(rows)
