"""Admin Features 03 — Source Registry.

Central registry of domains, hostnames/URLs, IPv4/IPv6 addresses, subdomains,
imported and discovered sources.  Uses the existing registry_entries table and
keeps every historical row.
"""
import json
import logging

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.keyboards.admin_kb import (
    feature_section_menu, submenu_kb, back_to_admin_menu,
)
from bot.ui import design
from bot.ui.formatting import render
from database.db import get_db, now_iso
from registry.registry import (
    get_registry_history, normalize_source_target, source_type_for,
)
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


def _check_permission_allowed(tg_id):
    return has_permission(tg_id, PERM_SOURCE_MGMT)


async def _all_rows():
    await ensure_source_fields()
    db = await get_db()
    return await db.fetchall("SELECT * FROM registry_entries ORDER BY registry_number DESC")


def detect_duplicates(rows):
    groups = {}
    for row in rows:
        if str(row.get("status") or "").upper() in ("MERGED", "REJECTED"):
            continue
        alias_row = row.get("host")
        key = normalize_source_target(alias_row)
        # Normalize trailing dot, case and URL wrapper.
        if key.startswith(("http://", "https://")):
            key = key.split("://", 1)[1].split("/", 1)[0]
        groups.setdefault(key, []).append(row)
    groups = {k: v for k, v in groups.items() if len(v) > 1}
    return groups


async def source_stats():
    rows = await _all_rows()
    db = await get_db()
    dismissed = await db.fetchall("SELECT pair_key FROM source_duplicate_dismissals")
    dismissed_keys = {r.get("pair_key") for r in dismissed}
    duplicate_groups = detect_duplicates(rows)
    duplicates_count = sum(
        1 for key in duplicate_groups if key not in dismissed_keys
    )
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
        ("🗄️ All Sources", "admin:src:view:all:1"),
        ("🌐 Domains", "admin:src:view:domains:1"),
        ("🔗 Hostnames & URLs", "admin:src:view:hosts:1"),
        ("🔎 Subdomains", "admin:src:view:subdomains:1"),
        ("4️⃣ IPv4 Addresses", "admin:src:view:ipv4:1"),
        ("6️⃣ IPv6 Addresses", "admin:src:view:ipv6:1"),
        ("📥 Imported Sources", "admin:src:view:imported:1"),
        ("🛰️ Discovered Sources", "admin:src:view:discovered:1"),
        ("✅ Verified Sources", "admin:src:view:verified:1"),
        ("⚪ Unverified Sources", "admin:src:view:unverified:1"),
        ("❌ Rejected Sources", "admin:src:view:rejected:1"),
        ("🧩 Duplicate Records", "admin:src:view:duplicates:1"),
        ("🔍 Search Sources", "admin:src:search"),
        ("↻ Refresh", "admin:src:home"),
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
            if normalize_source_target(row.get("host")) not in stats["duplicate_groups"]:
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
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(
            "⬅️ Prev", callback_data="admin:src:view:%s:%d" % (view, page - 1),
        ))
    if page < pages:
        nav.append(InlineKeyboardButton(
            "➡️ Next", callback_data="admin:src:view:%s:%d" % (view, page + 1),
        ))
    if nav:
        kb.append(nav)
    # Sorting controls.
    kb.append([
        InlineKeyboardButton("🆕 Newest", callback_data="admin:src:sort:%s:newest" % view),
        InlineKeyboardButton("🕰️ Oldest", callback_data="admin:src:sort:%s:oldest" % view),
        InlineKeyboardButton("🔤 Name", callback_data="admin:src:sort:%s:name" % view),
    ])
    kb.append([
        InlineKeyboardButton("🔍 Search", callback_data="admin:src:search"),
        InlineKeyboardButton("↻ Refresh", callback_data="admin:src:view:%s:%d" % (view, page)),
        InlineKeyboardButton("🗄️ Registry", callback_data="admin:src:home"),
    ])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sec:sources", kb))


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
    history = await get_registry_history(row.get("host"), limit=20)
    scans = await db.fetchall(
        "SELECT job_id, scan_type, target, status, created_at FROM scan_jobs "
        "WHERE target LIKE ? ORDER BY id DESC LIMIT 10", ("%" + str(row.get("host")) + "%",),
    )
    discovered = await db.fetchall(
        "SELECT session_id, resolved_ip, http_status, classification, discovered_at "
        "FROM discovered_hosts WHERE host LIKE ? ORDER BY id DESC LIMIT 10",
        ("%" + str(row.get("host")) + "%",),
    )
    imports = await db.fetchall(
        "SELECT import_id, module, filename, validation_status, created_at FROM import_items "
        "WHERE normalized_value LIKE ? ORDER BY id DESC LIMIT 10",
        ("%" + str(row.get("host")) + "%",),
    )
    reports = await db.fetchall(
        "SELECT report_id, format, status, created_at FROM report_records "
        "WHERE reference IN (SELECT job_id FROM scan_jobs WHERE target LIKE ?) "
        "ORDER BY id DESC LIMIT 10", ("%" + str(row.get("host")) + "%",),
    )
    base_host = normalize_source_target(row.get("host") or "")
    if base_host.startswith(("http://", "https://")):
        base_host = base_host.split("://", 1)[1].split("/", 1)[0]
    base_host = base_host.strip(".")
    sub_rows = []
    if base_host:
        sub_rows = await db.fetchall(
            "SELECT source_ref, host, verification_status FROM registry_entries "
            "WHERE host LIKE ? AND registry_number<>? ORDER BY registry_number DESC LIMIT 10",
            ("%." + base_host, int(number)),
        )
    tls_lines = []
    latest_scan = await db.fetchone(
        "SELECT result_json FROM scan_jobs WHERE target LIKE ? AND result_json IS NOT NULL "
        "ORDER BY id DESC LIMIT 1", ("%" + str(row.get("host")) + "%",),
    )
    if latest_scan and latest_scan.get("result_json"):
        try:
            parsed_scan = json.loads(latest_scan.get("result_json") or "{}")
        except Exception:
            parsed_scan = {}
        for label, key in (("TLS version", "tls_version"), ("SNI", "sni"),
                           ("Certificate validity", "tls_valid"),
                           ("Certificate state", "cert_state"),
                           ("Certificate issuer", "cert_issuer")):
            if parsed_scan.get(key) not in (None, ""):
                tls_lines.append(design.bullet("%s: %s" % (label, parsed_scan.get(key))))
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
        design.category("🌐", "Network and HTTP"),
        design.field("Resolved IP", row.get("resolved_ip") or "UNKNOWN"),
        design.field("HTTP status", row.get("http_status") or "UNKNOWN"),
        design.field("Server technology", row.get("server_tech") or "UNKNOWN"),
        design.field("CDN / proxy", row.get("cdn_proxy") or "UNKNOWN"),
        design.field("Discovery source", row.get("discovery_source") or "-"),
        design.field("Working subdomains", row.get("working_subdomains") or "-"),
        "",
        design.category("🗂️", "Verification History"),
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
    lines += ["", design.category("🔍", "Related Scans")]
    if scans:
        for scan in scans:
            lines.append(design.bullet("%s · %s · %s · %s" % (
                scan.get("job_id"), scan.get("scan_type"), scan.get("status"),
                scan.get("target"),
            )))
    else:
        lines.append(design.note("No related scans found."))
    lines += ["", design.category("🛰️", "Discovery and Import History")]
    if discovered:
        for item in discovered:
            lines.append(design.bullet("Discovery %s · IP %s · HTTP %s · %s" % (
                item.get("session_id"), item.get("resolved_ip") or "-",
                item.get("http_status") or "-", item.get("classification") or "-",
            )))
    if imports:
        for item in imports:
            lines.append(design.bullet("Import %s · %s · %s · %s" % (
                item.get("import_id"), item.get("module"), item.get("filename"),
                item.get("validation_status"),
            )))
    if not discovered and not imports:
        lines.append(design.note("No discovery or import history found."))
    lines += ["", design.category("🔒", "TLS Findings")]
    if tls_lines:
        lines += tls_lines
    else:
        lines.append(design.note("No TLS findings were stored for related scans."))
    lines += ["", design.category("🧬", "Associated Subdomains")]
    if sub_rows:
        for sub in sub_rows:
            lines.append(design.bullet("%s · %s · %s" % (
                sub.get("source_ref") or "-", sub.get("host"),
                sub.get("verification_status") or "-",
            )))
    else:
        lines.append(design.note("No associated subdomain records found."))
    lines += ["", design.category("📄", "Related Reports")]
    if reports:
        for rep in reports:
            lines.append(design.bullet("%s · %s · %s · %s" % (
                rep.get("report_id"), rep.get("format") or "-",
                rep.get("status") or "-", str(rep.get("created_at") or "")[:19],
            )))
    else:
        lines.append(design.note("No related reports found."))
    kb = [[
        InlineKeyboardButton("🔍 Search", callback_data="admin:src:search"),
        InlineKeyboardButton("↻ Re-verify", callback_data="admin:src:verify:%s" % number),
    ]]
    if tg_id and await has_permission(tg_id, PERM_SOURCE_MGMT):
        kb.append([InlineKeyboardButton(
            "🧩 Find Duplicates", callback_data="admin:src:duplicates:%s" % number,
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
        InlineKeyboardButton("❌ Cancel", callback_data="admin:src:home"),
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
        lines.append(design.category("🧩", key))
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
                    "🔗 Merge #%s into #%s" % (dup_row["registry_number"], primary["registry_number"]),
                    callback_data="admin:src:merge:%s:%s" % (primary["registry_number"], dup_row["registry_number"]),
                ),
                InlineKeyboardButton(
                    "✅ Dismiss",
                    callback_data="admin:src:dismiss:%s" % key[:40],
                ),
            ])
        kb.append([InlineKeyboardButton(
            "👁️ Compare #%s" % primary["registry_number"],
            callback_data="admin:src:detail:%s" % primary["registry_number"],
        )])
    if not groups:
        lines.append(design.note("No duplicate source records were detected."))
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
        [InlineKeyboardButton("🧩 Duplicates", callback_data="admin:src:view:duplicates:1")],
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
        [InlineKeyboardButton("🧩 Duplicate Records", callback_data="admin:src:view:duplicates:1")],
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
