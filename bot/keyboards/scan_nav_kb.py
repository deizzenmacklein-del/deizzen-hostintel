"""Keyboards for interactive scan result navigation."""
from bot.ui.emoji import get as _emoji_get
from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.keyboards import layout
from bot.keyboards.user_kb import (
    back_row, handoff_report_kb, image_report_kb, nav_row,
    BACK_SECTION, MAIN_DASHBOARD,
)


def download_button_row(job_id):
    """One Download row; format choices open in their own menu."""
    return [InlineKeyboardButton(
        (_emoji_get('reports.download', '📥') + " Download"),
        callback_data=f"export:{job_id}:menu",
    )]


def _file_rows(job_id):
    return download_button_row(job_id)


def scan_result_menu(job_id, kind="HOST_SCAN", cancellable=False, discovery=None,
                     provider=False, dead=False, image=None):
    kind = kind or "HOST_SCAN"
    # An Image Scanner host report keeps only Image Scanner actions.
    # It never shows the general Host Scanner section menu.
    if kind == "HOST_SCAN" and image and not discovery:
        return image_report_kb(job_id, image)
    # A conclusively dead host has no reachable service to investigate.  Its
    # menu keeps the intelligence report and the applicable Full User Menu and
    # Subdomain Discovery actions; host/DNS/IP/server submenus stay hidden.
    if kind == "HOST_SCAN" and dead and not discovery and not image:
        return layout.make_keyboard([
            [InlineKeyboardButton((_emoji_get('reports.generate', '📄') + " Full Report"), callback_data=f"scanview:{job_id}:full")],
            _file_rows(job_id),
            [InlineKeyboardButton((_emoji_get('ui.subdomain_discovery_d83260', '🔎') + " Subdomain Discovery"), callback_data=f"scan_discover:{job_id}")],
            [InlineKeyboardButton((_emoji_get('ui.full_user_menu_b57459', '👥') + " Full User Menu"), callback_data="user:usermenu")],
            back_row(),
            [InlineKeyboardButton((_emoji_get('navigation.dashboard', '🏠') + " Back to Main Dashboard"), callback_data="user:menu")],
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
                InlineKeyboardButton((_emoji_get('ui.ports_services_b3a6f9', '🚪') + " Ports & Services"), callback_data=f"scanview:{job_id}:ports"),
                InlineKeyboardButton((_emoji_get('ui.complete_report_edd057', '📊') + " Complete Report"), callback_data=f"scanview:{job_id}:full"),
            ],
            [InlineKeyboardButton((_emoji_get('ui.view_full_report_c9ebc9', '📜') + " View Full Report"), callback_data=f"scanview:{job_id}:full")],
            _file_rows(job_id),
            back_row(),
            nav_row("user:host_scanner"),
        ]
        if cancellable:
            rows.append([InlineKeyboardButton((_emoji_get('navigation.cancel', '❌') + " Cancel Scan"), callback_data=f"scan_cancel:{job_id}:port")])
        return layout.make_keyboard(rows)
    if kind == "SNI_SCAN":
        rows = [
            [
                InlineKeyboardButton((_emoji_get('ui.certificate_d58169', '🔐') + " Certificate"), callback_data=f"scanview:{job_id}:tls"),
                InlineKeyboardButton((_emoji_get('ui.complete_report_edd057', '📊') + " Complete Report"), callback_data=f"scanview:{job_id}:full"),
            ],
            [InlineKeyboardButton((_emoji_get('ui.view_full_report_c9ebc9', '📜') + " View Full Report"), callback_data=f"scanview:{job_id}:full")],
            _file_rows(job_id),
            back_row(),
            nav_row("user:usermenu"),
        ]
        return layout.make_keyboard(rows)
    if kind == "WS_TEST":
        rows = [
            [
                InlineKeyboardButton((_emoji_get('ui.upgrade_tls_04668c', '🌐') + " Upgrade & TLS"), callback_data=f"scanview:{job_id}:http"),
                InlineKeyboardButton((_emoji_get('ui.complete_report_edd057', '📊') + " Complete Report"), callback_data=f"scanview:{job_id}:full"),
            ],
            [InlineKeyboardButton((_emoji_get('ui.view_full_report_c9ebc9', '📜') + " View Full Report"), callback_data=f"scanview:{job_id}:full")],
            _file_rows(job_id),
            back_row(),
            nav_row("user:usermenu"),
        ]
        return layout.make_keyboard(rows)
    rows = [
        [
            InlineKeyboardButton((_emoji_get('ui.dns_domain_84055d', '🧭') + " DNS & Domain"), callback_data=f"scanview:{job_id}:dns"),
            InlineKeyboardButton((_emoji_get('ui.ip_network_e97bd2', '🌍') + " IP & Network"), callback_data=f"scanview:{job_id}:ip"),
        ],
        [
            InlineKeyboardButton((_emoji_get('ui.server_tech_3c4d85', '🖥️') + " Server & Tech"), callback_data=f"scanview:{job_id}:tech"),
            InlineKeyboardButton((_emoji_get('ui.http_https_4f588b', '🌐') + " HTTP/HTTPS"), callback_data=f"scanview:{job_id}:http"),
        ],
        [
            InlineKeyboardButton((_emoji_get('ui.tls_certificate_75c1e0', '🔐') + " TLS & Certificate"), callback_data=f"scanview:{job_id}:tls"),
            InlineKeyboardButton((_emoji_get('ui.dnssec_c7b526', '🛡️') + " DNSSEC"), callback_data=f"scanview:{job_id}:dnssec"),
        ],
        [
            InlineKeyboardButton((_emoji_get('ui.security_f45eb3', '🛡️') + " Security"), callback_data=f"scanview:{job_id}:security"),
            InlineKeyboardButton((_emoji_get('ui.ports_services_b3a6f9', '🚪') + " Ports & Services"), callback_data=f"scanview:{job_id}:ports"),
        ],
        [
            InlineKeyboardButton((_emoji_get('ui.cdn_hosting_3a0b84', '☁️') + " CDN & Hosting"), callback_data=f"scanview:{job_id}:cdn"),
            InlineKeyboardButton((_emoji_get('ui.performance_41fc78', '⚡') + " Performance"), callback_data=f"scanview:{job_id}:perf"),
        ],
        [
            InlineKeyboardButton((_emoji_get('ui.subdomains_cf87f0', '🔍') + " Subdomains"), callback_data=f"scanview:{job_id}:related"),
            InlineKeyboardButton((_emoji_get('ui.redirects_c5857c', '🔗') + " Redirects"), callback_data=f"scanview:{job_id}:redirect"),
        ],
        [InlineKeyboardButton(
            (_emoji_get('ui.discover_subdomains_56e0f1', '🔎') + " Discover Subdomains"),
            callback_data=f"scan_discover:{job_id}",
        )],
    ]
    if provider:
        rows.append([InlineKeyboardButton(
            (_emoji_get('ui.hotspot_provider_1b027c', '🏢') + " Hotspot Provider"), callback_data=f"scanview:{job_id}:hotspot",
        )])
    rows.extend([
        [InlineKeyboardButton((_emoji_get('ui.rescan_f606d8', '🔄') + " Rescan"), callback_data=f"scanview:{job_id}:rescan")],
        [InlineKeyboardButton((_emoji_get('ui.view_full_report_c9ebc9', '📜') + " View Full Report"), callback_data=f"scanview:{job_id}:full")],
        _file_rows(job_id),
        back_row(),
        nav_row("user:host_scanner"),
    ])
    if cancellable:
        rows.append([InlineKeyboardButton((_emoji_get('navigation.cancel', '❌') + " Cancel Scan"), callback_data=f"scan_cancel:{job_id}:host")])
    return layout.make_keyboard(rows)


def section_nav(job_id, section, page=1, total=1, discovery=None, image=None):
    if discovery:
        return handoff_report_kb(
            job_id,
            back_callback=discovery.get("back_callback") or "user:usermenu",
        )
    if image:
        rows = []
        if total and total > 1:
            nav = []
            if page > 1:
                nav.append(InlineKeyboardButton((_emoji_get('navigation.previous', '⬅️') + " Prev"), callback_data=f"scanview:{job_id}:{section}:{page-1}"))
            if page < total:
                nav.append(InlineKeyboardButton((_emoji_get('navigation.next', '➡️') + " Next"), callback_data=f"scanview:{job_id}:{section}:{page+1}"))
            if nav:
                rows.append(nav)
            rows.append([InlineKeyboardButton((_emoji_get('reports.generate', '📄') + " Page %d of %d") % (page, total), callback_data=f"scanview:{job_id}:{section}:{page}")])
        rows.append([InlineKeyboardButton((_emoji_get('ui.view_full_report_c9ebc9', '📄') + " View Full Report"), callback_data=f"scanview:{job_id}:full")])
        rows.append([
            InlineKeyboardButton((_emoji_get('navigation.back', '↩️') + " Back to Image Scanner"), callback_data="user:image"),
            InlineKeyboardButton((_emoji_get('navigation.dashboard', '🏠') + " Main Dashboard"), callback_data="user:menu"),
        ])
        return layout.make_keyboard(rows)
    rows = []
    if total and total > 1:
        rows.append([InlineKeyboardButton(
            (_emoji_get('reports.generate', '📄') + " Page %d of %d") % (page, total),
            callback_data=f"scanview:{job_id}:{section}:{page}",
        )])
        nav = []
        if page > 1:
            nav.append(InlineKeyboardButton((_emoji_get('navigation.previous', '⬅️') + " Prev"), callback_data=f"scanview:{job_id}:{section}:{page-1}"))
        if page < total:
            nav.append(InlineKeyboardButton((_emoji_get('navigation.next', '➡️') + " Next"), callback_data=f"scanview:{job_id}:{section}:{page+1}"))
        if nav:
            rows.append(nav)
    rows.append([InlineKeyboardButton((_emoji_get('ui.view_full_report_c9ebc9', '📜') + " View Full Report"), callback_data=f"scanview:{job_id}:full")])
    rows.extend(back_row() for _ in (0,))
    rows.append(nav_row(f"scanview:{job_id}:menu"))
    return layout.make_keyboard(rows)
