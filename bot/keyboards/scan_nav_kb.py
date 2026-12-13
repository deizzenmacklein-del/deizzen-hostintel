"""Keyboards for interactive scan result navigation."""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup


def _file_rows(job_id):
    return [
        InlineKeyboardButton("📄 PDF", callback_data=f"export:{job_id}:pdf"),
        InlineKeyboardButton("📝 TXT", callback_data=f"export:{job_id}:txt"),
    ]


def scan_result_menu(job_id, kind="HOST_SCAN", cancellable=False):
    if kind == "PORT_SCAN":
        rows = [
            [
                InlineKeyboardButton("🚪 Ports & Services", callback_data=f"scanview:{job_id}:ports"),
                InlineKeyboardButton("📊 Complete Report", callback_data=f"scanview:{job_id}:full"),
            ],
            [InlineKeyboardButton("📜 View Full Report", callback_data=f"scanview:{job_id}:full")],
            _file_rows(job_id),
            [InlineKeyboardButton("⬅️ Back to Dashboard", callback_data="user:menu")],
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
            [InlineKeyboardButton("⬅️ Back to Dashboard", callback_data="user:menu")],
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
            [InlineKeyboardButton("⬅️ Back to Dashboard", callback_data="user:menu")],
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
        [InlineKeyboardButton("🔄 Rescan", callback_data=f"scanview:{job_id}:rescan")],
        [InlineKeyboardButton("📜 View Full Report", callback_data=f"scanview:{job_id}:full")],
        _file_rows(job_id),
        [InlineKeyboardButton("⬅️ Back to Dashboard", callback_data="user:menu")],
    ]
    if cancellable:
        rows.append([InlineKeyboardButton("❌ Cancel Scan", callback_data=f"scan_cancel:{job_id}:host")])
    return InlineKeyboardMarkup(rows)


def section_nav(job_id, section, page=1, total=1):
    rows = []
    nav = []
    if total and total > 1:
        if page > 1:
            nav.append(InlineKeyboardButton("⬅️ Prev", callback_data=f"scanview:{job_id}:{section}:{page-1}"))
        nav.append(InlineKeyboardButton(f"{page}/{total}", callback_data=f"scanview:{job_id}:{section}:{page}"))
        if page < total:
            nav.append(InlineKeyboardButton("Next ➡️", callback_data=f"scanview:{job_id}:{section}:{page+1}"))
    if nav:
        rows.append(nav)
    rows.append([InlineKeyboardButton("📜 View Full Report", callback_data=f"scanview:{job_id}:full")])
    rows.append([
        InlineKeyboardButton("⬅️ Back to Sections", callback_data=f"scanview:{job_id}:menu"),
        InlineKeyboardButton("⬅️ Back to Dashboard", callback_data="user:menu"),
    ])
    return InlineKeyboardMarkup(rows)
