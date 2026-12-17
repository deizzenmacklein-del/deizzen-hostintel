"""Admin Features 03 — Source Registry.

Central registry of domains, hostnames/URLs, IPv4/IPv6 addresses, subdomains,
imported and discovered sources.  Uses the existing registry_entries table and
keeps every historical row.
"""
from bot.ui.emoji import get as _emoji_get
import json
import logging

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.keyboards.admin_kb import (
    feature_section_menu, submenu_kb, back_to_admin_menu,
    admin_export_items, admin_export_row,
)
from bot.ui import design
from bot.ui.formatting import render
from database.db import get_db, now_iso
from registry.registry import (
    get_registry_history, normalize_source_target, source_type_for,
)
from urllib.parse import urlparse
from security.audit import log_audit
from security.auth import PERM_SOURCE_MGMT, has_permission

logger = logging.getLogger(__name__)

VIEWS = {
    "all": ("All Sources", None),
    "domains": ("Domains", "DOMAIN"),
    "hosts": ("Hostnames & URLs", "HOST"),
    "subdomains": ("Subdomains", "SUBDOMAIN"),
    "ipv4": ("IPv4 Addresses", "IPV4"),
    "ipv6": ("IPv6 Addresses", "IPV6"),
    "imported": ("Imported Sources", "IMPORTED"),
    "discovered": ("Discovered Sources", "DISCOVERED"),
    "verified": ("Verified Sources", "VERIFIED"),
    "unverified": ("Unverified Sources", "UNVERIFIED"),
    "rejected": ("Rejected Sources", "REJECTED"),
    "duplicates": ("Duplicate Records", "DUPLICATES"),
}


async def _screen(q, text, markup=None):
    from bot.handlers.callbacks import replace_screen
    await replace_screen(q, render(text), markup=markup)


async def ensure_source_fields():
    db = await get_db()
    rows = await db.fetchall(
        "SELECT registry_number, host, source_ref, target_type, origin, "
        "verification_status, http_status, status FROM registry_entries"
    )
    for row in rows:
        data = {}
        if not row.get("source_ref"):
            data["source_ref"] = "SRC-%06d" % int(row["registry_number"])
        if not row.get("target_type"):
            data["target_type"] = source_type_for(row.get("host"))
        if not row.get("origin"):
            data["origin"] = "SCAN"
        if not row.get("verification_status"):
            try:
                code = int(row.get("http_status"))
            except (TypeError, ValueError):
                code = 0
            data["verification_status"] = (
                "VERIFIED" if 100 <= code < 500 else "UNVERIFIED"
            )
        if str(row.get("status") or "").upper() == "REJECTED":
            data["verification_status"] = "REJECTED"
        if data:
            await db.update("registry_entries", data, "registry_number=?",
                            (row["registry_number"],))


async def _all_rows():
    await ensure_source_fields()
    db = await get_db()
    return await db.fetchall("SELECT * FROM registry_entries ORDER BY registry_number DESC")


def duplicate_key(host):
    """Shared hostname identity for duplicate detection and exports.

    Normalizes case, trailing dots and URL wrappers (including URL hostnames
    with a port or path) so the screen, analytics and exports agree.
    """
    raw = normalize_source_target(host)
    if not raw:
        return ""
    if "://" in raw:
        try:
            parsed = urlparse(raw)
            raw = parsed.hostname or raw.split("://", 1)[1].split("/", 1)[0]
        except Exception:
            raw = raw.split("://", 1)[1].split("/", 1)[0]
    return str(raw).strip().lower().rstrip(".").strip("[]")


async def dismissed_duplicate_pairs():
    db = await get_db()
    rows = await db.fetchall("SELECT pair_key FROM source_duplicate_dismissals")
    return {
        str(row.get("pair_key") or "").strip().lower().rstrip(".")
        for row in rows if row.get("pair_key") is not None
    }


def _pair_dismissed(key, dismissed):
    clean = str(key or "").strip().lower().rstrip(".")
    return clean in dismissed or clean[:40] in dismissed


def detect_duplicates(rows, dismissed_keys=None):
    dismissed = {
        str(key or "").strip().lower().rstrip(".")
        for key in (dismissed_keys or ())
    }
    groups = {}
    for row in rows:
        if str(row.get("status") or "").upper() in ("MERGED", "REJECTED"):
            continue
        key = duplicate_key(row.get("host"))
        if not key:
            continue
        groups.setdefault(key, []).append(row)
    groups = {
        key: value for key, value in groups.items()
        if len(value) > 1 and not _pair_dismissed(key, dismissed)
    }
    return groups


def filter_duplicate_rows(rows, groups):
    return [
        row for row in rows
        if str(row.get("status") or "").upper() not in ("MERGED", "REJECTED")
        and duplicate_key(row.get("host")) in groups
    ]


async def source_stats():
    rows = await _all_rows()
    dismissed_keys = await dismissed_duplicate_pairs()
    duplicate_groups = detect_duplicates(rows, dismissed_keys=dismissed_keys)
    duplicates_count = len(duplicate_groups)
    return {
        "total": len(rows),
        "domains": sum(1 for r in rows if r.get("target_type") == "DOMAIN"),
        "hostnames": sum(1 for r in rows if r.get("target_type") in ("HOST", "URL")),
        "subdomains": sum(1 for r in rows if r.get("target_type") == "SUBDOMAIN"),
        "ipv4": sum(1 for r in rows if r.get("target_type") == "IPV4"),
        "ipv6": sum(1 for r in rows if r.get("target_type") == "IPV6"),
        "imported": sum(1 for r in rows if str(r.get("origin") or "").upper() in ("IMPORT", "IMPORTED")),
        "discovered": sum(1 for r in rows if str(r.get("origin") or "").upper() in ("DISCOVERY", "DISCOVERED", "SUBDOMAIN")),
        "verified": sum(1 for r in rows if r.get("verification_status") == "VERIFIED"),
        "unverified": sum(1 for r in rows if r.get("verification_status") == "UNVERIFIED"),
        "rejected": sum(1 for r in rows if r.get("verification_status") == "REJECTED" or str(r.get("status") or "").upper() == "REJECTED"),
        "duplicates": duplicates_count,
        "duplicate_groups": duplicate_groups,
        "dismissed": dismissed_keys,
    }


async def dashboard(q, tg_id):
    from bot.ui.emoji import get as emoji_get
    stats = await source_stats()
    lines = [
        design.admin_signature("Source Registry")[0], design.ADMIN_RULE,
        design.display("SOURCE REGISTRY"), "",
        design.field("Total registered sources", stats["total"]),
        design.field("Domains", stats["domains"]),
        design.field("Hostnames & URLs", stats["hostnames"]),
        design.field("Subdomains", stats["subdomains"]),
        design.field("IPv4 addresses", stats["ipv4"]),
        design.field("IPv6 addresses", stats["ipv6"]),
        design.field("Imported sources", stats["imported"]),
        design.field("Discovered sources", stats["discovered"]),
        design.field("Verified sources", stats["verified"]),
        design.field("Unverified sources", stats["unverified"]),
        design.field("Rejected sources", stats["rejected"]),
        design.field("Duplicate records", stats["duplicates"]),
        "",
        design.note("One central registry. Scan, import and discovery keep their references."),
    ]
    items = [
        ("%s All Sources" % emoji_get("sources.all", (_emoji_get('ui.glyph_file_cabinet_a0d1e7', '🗄️'))), "admin:src:view:all:1"),
        ("%s Domains" % emoji_get("sources.domains", (_emoji_get('ui.glyph_globe_with_meridians_c21061', '🌐'))), "admin:src:view:domains:1"),
        ("%s Hostnames & URLs" % emoji_get("sources.hosts", (_emoji_get('ui.glyph_link_symbol_02dcd8', '🔗'))), "admin:src:view:hosts:1"),
        ("%s Subdomains" % emoji_get("sources.subdomains", (_emoji_get('ui.glyph_right_pointing_magnifying_glass_032312', '🔎'))), "admin:src:view:subdomains:1"),
        ("%s IPv4 Addresses" % emoji_get("sources.ipv4", "4️⃣"), "admin:src:view:ipv4:1"),
        ("%s IPv6 Addresses" % emoji_get("sources.ipv6", "6️⃣"), "admin:src:view:ipv6:1"),
        ("%s Imported Sources" % emoji_get("sources.imported", (_emoji_get('ui.glyph_inbox_tray_c7c7f3', '📥'))), "admin:src:view:imported:1"),
        ("%s Discovered Sources" % emoji_get("sources.discovered", (_emoji_get('ui.glyph_satellite_5fbd2b', '🛰️'))), "admin:src:view:discovered:1"),
        ("%s Verified Sources" % emoji_get("sources.verified", (_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅'))), "admin:src:view:verified:1"),
        ("%s Unverified Sources" % emoji_get("sources.unverified", (_emoji_get('ui.glyph_medium_white_circle_ab075e', '⚪'))), "admin:src:view:unverified:1"),
        ("%s Rejected Sources" % emoji_get("sources.rejected", (_emoji_get('ui.glyph_cross_mark_dc95ab', '❌'))), "admin:src:view:rejected:1"),
        ("%s Duplicate Records" % emoji_get("sources.duplicates", (_emoji_get('ui.glyph_jigsaw_puzzle_piece_0aa4d6', '🧩'))), "admin:src:view:duplicates:1"),
        ("%s Search Sources" % emoji_get("sources.search", (_emoji_get('ui.glyph_left_pointing_magnifying_glass_4019c4', '🔍'))), "admin:src:search"),
        ("%s Refresh" % emoji_get("sources.refresh", _emoji_get("navigation.refresh_small", "↻")), "admin:src:home"),
        *admin_export_items("sources", "all"),
    ]
    await _screen(q, "\n".join(lines), feature_section_menu("sources", items))


async def _filter_rows(rows, view, query=None, sort="newest"):
    stats = await source_stats()
    view = str(view or "all").lower()
    out = []
    for row in rows:
        rtype = row.get("target_type")
        origin = str(row.get("origin") or "").upper()
        vstatus = str(row.get("verification_status") or "").upper()
        if view == "domains" and rtype != "DOMAIN":
            continue
        if view == "hosts" and rtype not in ("HOST", "URL"):
            continue
        if view == "subdomains" and rtype != "SUBDOMAIN":
            continue
        if view == "ipv4" and rtype != "IPV4":
            continue
        if view == "ipv6" and rtype != "IPV6":
            continue
        if view == "imported" and origin not in ("IMPORT", "IMPORTED"):
            continue
        if view == "discovered" and origin not in ("DISCOVERY", "DISCOVERED", "SUBDOMAIN"):
            continue
        if view == "verified" and vstatus != "VERIFIED":
            continue
        if view == "unverified" and vstatus != "UNVERIFIED":
            continue
        if view == "rejected" and not (vstatus == "REJECTED" or str(row.get("status") or "").upper() == "REJECTED"):
            continue
        if view == "duplicates":
            if duplicate_key(row.get("host")) not in stats["duplicate_groups"]:
                continue
        if query:
            hay = " ".join(str(row.get(k) or "") for k in (
                "host", "resolved_ip", "source_ref", "registry_number",
                "target_type", "origin", "verification_status",
            )).lower()
            if str(query).lower() not in hay:
                continue
        out.append(row)
    if sort == "oldest":
        out.sort(key=lambda r: int(r.get("registry_number") or 0))
    elif sort == "name":
        out.sort(key=lambda r: normalize_source_target(r.get("host")))
    elif sort == "status":
        out.sort(key=lambda r: (str(r.get("verification_status") or ""), -int(r.get("registry_number") or 0)))
    else:
        out.sort(key=lambda r: -int(r.get("registry_number") or 0))
    return out


async def show_view(q, tg_id, view="all", page=1, context=None, query=None,
                    sort="newest"):
    view = str(view or "all").lower()
    if view not in VIEWS:
        view = "all"
    rows = await _filter_rows(await _all_rows(), view, query, sort)
    per_page = 8
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    pages = max(1, (len(rows) + per_page - 1) // per_page)
    page = min(page, pages)
    shown = rows[(page - 1) * per_page:page * per_page]
    title = VIEWS[view][0]
    lines = [
        design.admin_signature(title)[0], design.ADMIN_RULE,
        design.display(title.upper()), "",
        design.field("Records", "%d · page %d/%d" % (len(rows), page, pages)),
        design.field("Sort", sort),
    ]
    if query:
        lines.append(design.field("Search", query))
    lines.append("")
    kb = []
    for row in shown:
        ref = row.get("source_ref") or "SRC-%06d" % int(row.get("registry_number") or 0)
        glyph, _ = design.status_word(row.get("verification_status"))
        lines.append(design.bullet("%s %s · %s" % (glyph, ref, row.get("host"))))
        lines.append(design.note(
            "  type %s · %s · origin %s · created %s · last verified %s" % (
                row.get("target_type") or "-",
                row.get("verification_status") or "-",
                row.get("origin") or "-",
                str(row.get("first_discovered") or "-")[:16],
                str(row.get("last_verified") or "-")[:16],
            )
        ))
        kb.append([InlineKeyboardButton(
            "%s %s · %s" % (glyph, ref, str(row.get("host"))[:38]),
            callback_data="admin:src:detail:%s" % row.get("registry_number"),
        )])
    if not shown:
        lines.append(design.note("No source records match this view."))
    from reports.admin_export import encode_admin_query
    query_token = encode_admin_query(query) if query else None

    def _view_cb(page_number):
        callback = "admin:src:view:%s:%d" % (view, page_number)
        if query_token:
            callback += ":%s" % query_token
        return callback

    def _sort_cb(sort_key):
        callback = "admin:src:sort:%s:%s" % (view, sort_key)
        if query_token:
            callback += ":%s" % query_token
        return callback

    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(
            ("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data=_view_cb(page - 1),
        ))
    if page < pages:
        nav.append(InlineKeyboardButton(
            ("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data=_view_cb(page + 1),
        ))
    if nav:
        kb.append(nav)
    # Sorting controls.
    kb.append([
        InlineKeyboardButton((_emoji_get('ui.newest_37cf7e', '🆕') + " Newest"), callback_data=_sort_cb("newest")),
        InlineKeyboardButton((_emoji_get('ui.oldest_462592', '🕰️') + " Oldest"), callback_data=_sort_cb("oldest")),
    ])
    kb.append([InlineKeyboardButton((_emoji_get('ui.name_da1257', '🔤') + " Name"), callback_data=_sort_cb("name"))])
    kb.append([
        InlineKeyboardButton((_emoji_get('sources.search', '🔍') + " Search"), callback_data="admin:src:search"),
        InlineKeyboardButton((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), callback_data=_view_cb(page)),
    ])
    kb.append([InlineKeyboardButton((_emoji_get('ui.registry_27dae2', '🗄️') + " Registry"), callback_data="admin:src:home")])
    kb.append(admin_export_row("sources", view, query=query))
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:sources", kb))


def _plain_host(value):
    """Return one host key for exact source association (never a LIKE)."""
    text = normalize_source_target(value or "")
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.strip().strip(".").lower()


def _same_host(left, right):
    a, b = _plain_host(left), _plain_host(right)
    return bool(a and b and a == b)


async def show_detail(q, tg_id, number):
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM registry_entries WHERE registry_number=?", (number,),
    )
    if not row:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Source Not Found"), "",
            design.warning("No source record has that reference."),
        ]), back_to_admin_menu())
        return
    ref = row.get("source_ref") or "SRC-%06d" % int(number)
    host_value = row.get("host")
    history = await get_registry_history(host_value, limit=20)
    # Exact normalized matching prevents a scan for evil-example.com from
    # appearing under example.com.  Read a bounded recent window and compare
    # in Python because stored targets may include a scheme, path or port.
    scan_candidates = await db.fetchall(
        "SELECT * FROM scan_jobs ORDER BY id DESC LIMIT 500"
    )
    scans = [s for s in scan_candidates if _same_host(s.get("target"), host_value)][:10]
    scan_job_ids = [s.get("job_id") for s in scans if s.get("job_id")]
    discovered_candidates = await db.fetchall(
        "SELECT session_id, host, resolved_ip, http_status, classification, discovered_at "
        "FROM discovered_hosts ORDER BY id DESC LIMIT 500"
    )
    discovered = [d for d in discovered_candidates if _same_host(d.get("host"), host_value)][:10]
    import_candidates = await db.fetchall(
        "SELECT i.import_id, i.normalized_value, i.validation_status, i.created_at, "
        "r.module, r.filename, r.user_telegram_id "
        "FROM import_items i JOIN import_records r ON r.import_id=i.import_id "
        "ORDER BY i.id DESC LIMIT 500"
    )
    imports = [i for i in import_candidates if _same_host(i.get("normalized_value"), host_value)][:10]
    reports = []
    if scan_job_ids:
        marks = ",".join("?" for _ in scan_job_ids)
        reports = await db.fetchall(
            "SELECT report_id, report_type, reference, format, status, created_at "
            "FROM report_records WHERE reference IN (%s) ORDER BY id DESC LIMIT 10" % marks,
            tuple(scan_job_ids),
        )
    elif any(str(s.get("scan_type") or "").upper() == "IMAGE_SCAN" for s in scans):
        reports = []
    base_host = _plain_host(host_value)
    sub_rows = []
    if base_host:
        registry_candidates = await db.fetchall(
            "SELECT source_ref, host, verification_status FROM registry_entries "
            "WHERE registry_number<>? ORDER BY registry_number DESC LIMIT 500",
            (int(number),),
        )
        for candidate in registry_candidates:
            candidate_host = _plain_host(candidate.get("host"))
            if candidate_host and candidate_host.endswith("." + base_host):
                sub_rows.append(candidate)
                if len(sub_rows) >= 10:
                    break
    # Stored TLS evidence is shown only for scans of this exact host, with the
    # originating scan reference and observation timestamp.  It is historical
    # evidence, not a fresh verification.
    tls_lines = []
    for scan in scans[:5]:
        result = {}
        if scan.get("result_json"):
            try:
                result = json.loads(scan.get("result_json") or "{}")
            except Exception:
                result = {}
        tls = result.get("tls") if isinstance(result.get("tls"), dict) else {}
        cert_status = (
            result.get("certificate_status") or tls.get("certificate_status")
            or result.get("tls_valid") or result.get("cert_state")
        )
        tls_version = result.get("tls_version") or tls.get("tls_version")
        sni = result.get("sni") or tls.get("sni")
        issuer = result.get("cert_issuer") or tls.get("cert_issuer")
        observed = (
            result.get("timestamp") or scan.get("finished_at")
            or scan.get("created_at") or "-"
        )
        fields = []
        if tls_version:
            fields.append("TLS version %s" % tls_version)
        if sni:
            fields.append("SNI %s" % sni)
        if cert_status:
            fields.append("Certificate status %s" % cert_status)
        if issuer:
            fields.append("Issuer %s" % issuer)
        if result.get("cert_not_after") or tls.get("cert_not_after"):
            fields.append("Certificate expiry %s" % (
                result.get("cert_not_after") or tls.get("cert_not_after")))
        if fields:
            tls_lines.append(design.bullet(
                "Stored historical evidence · scan %s · observed %s · %s" % (
                    scan.get("job_id"), str(observed)[:19], " · ".join(fields),
                )
            ))
    # Also expose stored sni_results for related jobs that did not keep JSON.
    for job_id in scan_job_ids[:5]:
        sni_rows = await db.fetchall(
            "SELECT tls_version, cert_issuer, cert_trusted, hostname_match, scanned_at "
            "FROM sni_results WHERE job_id=? ORDER BY id DESC LIMIT 2", (job_id,),
        )
        for item in sni_rows:
            fields = []
            if item.get("tls_version"):
                fields.append("TLS version %s" % item["tls_version"])
            if item.get("cert_issuer"):
                fields.append("Issuer %s" % item["cert_issuer"])
            if item.get("cert_trusted") is not None:
                fields.append("Certificate trusted %s" % ("YES" if item["cert_trusted"] else "NO"))
            if item.get("hostname_match") is not None:
                fields.append("Hostname match %s" % ("YES" if item["hostname_match"] else "NO"))
            if fields and not any(job_id in line for line in tls_lines):
                tls_lines.append(design.bullet(
                    "Stored historical evidence · scan %s · observed %s · %s" % (
                        job_id, str(item.get("scanned_at") or "-")[:19], " · ".join(fields),
                    )
                ))
    lines = [
        design.admin_signature("Source Detail")[0], design.ADMIN_RULE,
        design.display("SOURCE DETAIL"), "",
        design.field("Source reference", ref),
        design.field("Registry number", number),
        design.field("Target", row.get("host")),
        design.field("Normalized target", normalize_source_target(row.get("host"))),
        design.field("Target type", row.get("target_type") or source_type_for(row.get("host"))),
        design.field("Status", row.get("verification_status")),
        design.field("Origin", row.get("origin") or "-"),
        design.field("Submitted by", (
            "%s%s" % (row.get("submitted_by") or "-",
                      (" (@" + str(row.get("submitted_username")).lstrip("@") + ")")
                      if row.get("submitted_username") else "")
        )),
        design.field("Created", str(row.get("first_discovered") or "-")[:19]),
        design.field("Last verified", str(row.get("last_verified") or "-")[:19]),
        "",
        design.category((_emoji_get('ui.glyph_globe_with_meridians_c21061', '🌐')), "Network and HTTP"),
        design.field("Resolved IP", row.get("resolved_ip") or "UNKNOWN"),
        design.field("HTTP status", row.get("http_status") or "UNKNOWN"),
        design.field("Server technology", row.get("server_tech") or "UNKNOWN"),
        design.field("CDN / proxy", row.get("cdn_proxy") or "UNKNOWN"),
        design.field("Discovery source", row.get("discovery_source") or "-"),
        design.field("Working subdomains", row.get("working_subdomains") or "-"),
        "",
        design.category((_emoji_get('ui.glyph_card_index_dividers_e82c39', '🗂️')), "Verification History"),
    ]
    if history:
        for item in history[:15]:
            lines.append(design.bullet("%s · %s%s · %s → %s" % (
                str(item.get("changed_at") or "")[:19], item.get("change_type"),
                ("/" + str(item.get("field_name"))) if item.get("field_name") else "",
                item.get("old_value") or "-", item.get("new_value") or "-",
            )))
    else:
        lines.append(design.note("No verification history recorded."))
    lines += ["", design.category((_emoji_get('ui.glyph_left_pointing_magnifying_glass_4019c4', '🔍')), "Related Scans")]
    if scans:
        for scan in scans:
            lines.append(design.bullet("%s · %s · %s · %s" % (
                scan.get("job_id"), scan.get("scan_type"), scan.get("status"),
                scan.get("target"),
            )))
    else:
        lines.append(design.note("No related scans found."))
    lines += ["", design.category((_emoji_get('ui.glyph_satellite_5fbd2b', '🛰️')), "Discovery and Import History")]
    if discovered:
        for item in discovered:
            lines.append(design.bullet("Discovery %s · IP %s · HTTP %s · %s" % (
                item.get("session_id"), item.get("resolved_ip") or "-",
                item.get("http_status") or "-", item.get("classification") or "-",
            )))
    if imports:
        for item in imports:
            lines.append(design.bullet("Import %s · %s · %s · %s" % (
                item.get("import_id"), item.get("module") or "-",
                item.get("filename") or "-", item.get("validation_status") or "-",
            )))
    if not discovered and not imports:
        lines.append(design.note("No discovery or import history found."))
    lines += ["", design.category((_emoji_get('ui.glyph_lock_9a5903', '🔒')), "TLS Findings (Stored Historical Evidence)")]
    if tls_lines:
        lines += tls_lines
        lines.append(design.note(
            "These findings come from stored scan results. They are not a fresh TLS verification."
        ))
    else:
        lines.append(design.note("No stored TLS findings were found for related scans."))
    lines += ["", design.category((_emoji_get('ui.glyph_dna_double_helix_e9ba6d', '🧬')), "Associated Subdomains")]
    if sub_rows:
        for sub in sub_rows:
            lines.append(design.bullet("%s · %s · %s" % (
                sub.get("source_ref") or "-", sub.get("host"),
                sub.get("verification_status") or "-",
            )))
    else:
        lines.append(design.note("No associated subdomain records found."))
    lines += ["", design.category((_emoji_get('ui.glyph_page_facing_up_c898d4', '📄')), "Related Reports")]
    if reports:
        for rep in reports:
            lines.append(design.bullet("%s · %s · %s · %s · %s" % (
                rep.get("report_id"), rep.get("report_type") or "-",
                rep.get("format") or "-", rep.get("status") or "-",
                str(rep.get("created_at") or "")[:19],
            )))
    else:
        lines.append(design.note("No related reports found."))
    kb = [[
        InlineKeyboardButton((_emoji_get('sources.search', '🔍') + " Search"), callback_data="admin:src:search"),
        InlineKeyboardButton((_emoji_get("navigation.refresh_small", "↻") + ' Re-verify'), callback_data="admin:src:verify:%s" % number),
    ]]
    if tg_id and await has_permission(tg_id, PERM_SOURCE_MGMT):
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.find_duplicates_519df8', '🧩') + " Find Duplicates"), callback_data="admin:src:duplicates:%s" % number,
        )])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:sources", kb))



async def search_prompt(q):
    lines = [
        design.admin_signature("Search Sources")[0], design.ADMIN_RULE,
        design.display("SEARCH SOURCES"), "",
        design.note("Send a target, IP address, source reference or target type to search."),
        design.note("Send /cancel to stop."),
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:sources", [[
        InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:src:home"),
    ]]))


async def show_search(q, tg_id, query):
    await show_view(q, tg_id, "all", 1, query=query)


async def show_duplicates(q, tg_id, focus_number=None):
    stats = await source_stats()
    groups = stats["duplicate_groups"]
    lines = [
        design.admin_signature("Duplicate Records")[0], design.ADMIN_RULE,
        design.display("DUPLICATE RECORDS"), "",
        design.field("Suspected duplicate groups", len(groups)),
        design.note("Duplicates are detected by normalized target identity. Merging keeps all historical references."),
        "",
    ]
    kb = []
    for key, rows in sorted(groups.items()):
        if focus_number is not None and not any(int(r["registry_number"]) == int(focus_number) for r in rows):
            continue
        lines.append(design.category((_emoji_get('ui.glyph_jigsaw_puzzle_piece_0aa4d6', '🧩')), key))
        for row in rows:
            lines.append(design.bullet("#%s · %s · type %s · origin %s" % (
                row["registry_number"], row["host"], row.get("target_type"),
                row.get("origin"),
            )))
        primary = rows[0]
        for dup_row in rows[1:]:
            refs = "|".join(str(r["registry_number"]) for r in rows)
            kb.append([
                InlineKeyboardButton(
                    (_emoji_get('ui.merge_into_9fcac2', '🔗') + " Merge #%s into #%s") % (dup_row["registry_number"], primary["registry_number"]),
                    callback_data="admin:src:merge:%s:%s" % (primary["registry_number"], dup_row["registry_number"]),
                ),
                InlineKeyboardButton(
                    (_emoji_get('ui.dismiss_3e58ba', '✅') + " Dismiss"),
                    callback_data="admin:src:dismiss:%s" % key[:40],
                ),
            ])
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.compare_46eb83', '👁️') + " Compare #%s") % primary["registry_number"],
            callback_data="admin:src:detail:%s" % primary["registry_number"],
        )])
    if not groups:
        lines.append(design.note("No duplicate source records were detected."))
    kb.append(admin_export_row(
        "sources", "duplicates",
        query=("#%s" % focus_number) if focus_number is not None else None,
    ))
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:sources", kb))


async def _require_source_perm(q, tg_id):
    if not await has_permission(tg_id, PERM_SOURCE_MGMT) and not await has_permission(tg_id, "scan_management"):
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
            design.warning("This account lacks the required permission."),
        ]), back_to_admin_menu())
        return False
    return True


async def merge_duplicate(q, tg_id, primary_number, duplicate_number):
    if not await _require_source_perm(q, tg_id):
        return
    db = await get_db()
    primary = await db.fetchone(
        "SELECT * FROM registry_entries WHERE registry_number=?", (primary_number,),
    )
    duplicate = await db.fetchone(
        "SELECT * FROM registry_entries WHERE registry_number=?", (duplicate_number,),
    )
    if not primary or not duplicate:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Source Not Found"), "",
            design.warning("One of the source records no longer exists."),
        ]), back_to_admin_menu())
        return
    if int(primary_number) == int(duplicate_number):
        await show_duplicates(q, tg_id)
        return
    # Keep the duplicate row and its history intact, but point its alias to
    # the primary record so historical references are not lost.
    now = now_iso()
    await db.execute(
        "INSERT INTO source_aliases (alias, registry_number, created_at) VALUES (?,?,?) "
        "ON CONFLICT(alias) DO UPDATE SET registry_number=excluded.registry_number",
        (duplicate["host"], primary_number, now),
    )
    await db.update(
        "registry_entries",
        {"status": "MERGED", "verification_status": "DUPLICATE",
         "updated_at": now},
        "registry_number=?", (duplicate_number,),
    )
    await db.insert("registry_history", {
        "registry_number": duplicate_number, "change_type": "MERGED",
        "field_name": "source_ref",
        "old_value": "SRC-%06d" % int(duplicate_number),
        "new_value": "SRC-%06d" % int(primary_number),
        "changed_at": now,
    })
    await log_audit(tg_id, "source_merged", "source", duplicate_number,
                    "merged into %s" % primary_number)
    await _screen(q, "\n".join([
        design.category(design.GLYPH["done"], "Duplicates Merged"), "",
        design.field("Primary source", "SRC-%06d" % int(primary_number)),
        design.field("Merged source", "SRC-%06d" % int(duplicate_number)),
        design.note("Both records and their historical scan references are preserved."),
    ]), InlineKeyboardMarkup([
        [InlineKeyboardButton((_emoji_get('ui.duplicates_26c683', '🧩') + " Duplicates"), callback_data="admin:src:view:duplicates:1")],
        *[list(r) for r in feature_section_menu("sources", []).inline_keyboard],
    ]))


async def dismiss_duplicate(q, tg_id, pair_key):
    if not await _require_source_perm(q, tg_id):
        return
    db = await get_db()
    await db.execute(
        "INSERT INTO source_duplicate_dismissals (pair_key, dismissed_by, dismissed_at) "
        "VALUES (?,?,?) ON CONFLICT(pair_key) DO UPDATE SET "
        "dismissed_by=excluded.dismissed_by, dismissed_at=excluded.dismissed_at",
        (pair_key, tg_id, now_iso()),
    )
    await log_audit(tg_id, "duplicate_dismissed", "source", pair_key)
    await _screen(q, "\n".join([
        design.category(design.GLYPH["done"], "Duplicate Classification Dismissed"), "",
        design.field("Pair", pair_key),
        design.note("Both source records stay unchanged."),
    ]), InlineKeyboardMarkup([
        [InlineKeyboardButton((_emoji_get('ui.duplicate_records_b5bb49', '🧩') + " Duplicate Records"), callback_data="admin:src:view:duplicates:1")],
        *[list(r) for r in back_to_admin_menu().inline_keyboard],
    ]))


async def reverify_source(q, tg_id, number):
    if not await _require_source_perm(q, tg_id):
        return
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM registry_entries WHERE registry_number=?", (number,),
    )
    if not row:
        await show_detail(q, tg_id, number)
        return
    # Re-derive verification from stored evidence only; never invent a result.
    try:
        code = int(row.get("http_status"))
    except (TypeError, ValueError):
        code = 0
    if str(row.get("status") or "").upper() in ("MERGED", "REJECTED"):
        status = row.get("verification_status") or str(row.get("status")).upper()
    else:
        status = "VERIFIED" if 100 <= code < 500 else "UNVERIFIED"
    await db.update("registry_entries", {
        "verification_status": status, "updated_at": now_iso(),
    }, "registry_number=?", (number,))
    await db.insert("registry_history", {
        "registry_number": number, "change_type": "VERIFICATION_CHECK",
        "field_name": "verification_status",
        "old_value": row.get("verification_status"), "new_value": status,
        "changed_at": now_iso(),
    })
    await log_audit(tg_id, "source_verified_from_evidence", "source", number, status)
    await show_detail(q, tg_id, number)


async def handle_text(update, context, text):
    data = getattr(context, "user_data", None) or {}
    if not data.get("admin_src_mode"):
        return False
    tg_id = update.effective_user.id
    data.pop("admin_src_mode", None)
    q = type("SrcTextQuery", (), {
        "from_user": update.effective_user,
        "message": update.effective_message,
        "data": "",
    })()
    await show_search(q, tg_id, text.strip())
    return True
