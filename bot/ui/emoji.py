"""Centralized emoji registry for DEIZZEN HOSTINTEL.

Emoji mappings live in the database under ``emoji_mappings`` and are cached in
memory so existing synchronous keyboard builders keep working.  Every lookup
falls back to the safe default mapping, so a missing, disabled or invalid
configuration can never stop a menu from opening.
"""
import re
import uuid
from datetime import datetime, timezone

from database.db import get_db, now_iso

# Stable mapping keys.  Defaults are the Phase 1 required initial values.
DEFAULT_MAPPINGS = {
    # Branding
    "brand.primary": ("Branding", "Brand", "⚡", "Primary brand mark"),
    "brand.signature": ("Branding", "Brand signature", "⚡", "Brand signature mark"),
    "brand.admin": ("Branding", "Admin control center", "👑", "Administrator heading"),
    "brand.owner": ("Branding", "Project owner", "👑", "Owner line"),
    "brand.developer": ("Branding", "Developer", "🛠️", "Developer line"),
    # Main navigation
    "navigation.user_panel": ("Main Navigation", "User Panel", "👤", "Open User Panel"),
    "navigation.admin_panel": ("Main Navigation", "Admin Panel", "🛡️", "Open Admin Panel"),
    "navigation.features": ("Main Navigation", "Features", "🧩", "Open Admin Features"),
    "navigation.secondary_menu": ("Main Navigation", "Menu", "📂", "Open secondary menu"),
    "navigation.back": ("Navigation and Back Buttons", "Back", "↩️", "Previous screen"),
    "navigation.back_submenu": ("Navigation and Back Buttons", "Back to Submenu", "↩️", "Parent submenu"),
    "navigation.back_section": ("Navigation and Back Buttons", "Back to Section", "↩️", "Parent section"),
    "navigation.dashboard": ("Navigation and Back Buttons", "Main Dashboard", "🏠", "Main dashboard"),
    "navigation.previous": ("Navigation and Back Buttons", "Previous", "⬅️", "Previous page"),
    "navigation.next": ("Navigation and Back Buttons", "Next", "➡️", "Next page"),
    "navigation.refresh": ("Navigation and Back Buttons", "Refresh", "🔄", "Refresh current screen"),
    "navigation.cancel": ("Navigation and Back Buttons", "Cancel", "❌", "Cancel action"),
    # User panel
    "user.reports": ("User Panel", "My Reports", "📄", "My Reports"),
    "user.history": ("User Panel", "Scan History", "🗂️", "Scan History"),
    "user.account": ("User Panel", "My Account", "👤", "My Account"),
    "user.notifications": ("User Panel", "Notifications", "🔔", "Notifications"),
    "user.import": ("User Panel", "Import", "📥", "Import targets"),
    "user.help": ("User Panel", "Help & Contact", "❓", "Help and contact"),
    "user.request": ("User Panel", "Send Request", "📝", "Send a request"),
    "user.invoices": ("User Panel", "My Invoices", "🧾", "My Invoices"),
    # Admin panel
    "admin.messages": ("Admin Panel", "Message Users", "✉️", "Message Users"),
    "admin.messages.one": ("Admin Panel", "Message One User", "👤", "Message one user"),
    "admin.messages.selected": ("Admin Panel", "Message Selected Users", "👥", "Message selected users"),
    "admin.messages.all": ("Admin Panel", "Message All Eligible Users", "📢", "Message all eligible users"),
    "admin.messages.by_status": ("Admin Panel", "Message by Account Status", "🏷️", "Message by account status"),
    "admin.messages.by_group": ("Admin Panel", "Message by User Group", "👥", "Message by user group"),
    "admin.messages.reports": ("Admin Panel", "Broadcast Stored Report", "📄", "Broadcast stored report"),
    "admin.messages.history": ("Admin Panel", "Message History", "📜", "Message history"),
    "admin.messages.failed": ("Admin Panel", "Failed Deliveries", "⚠️", "Failed deliveries"),
    "admin.messages.templates": ("Admin Panel", "Saved Templates", "📝", "Saved message templates"),
    "admin.invoices": ("Admin Panel", "Invoice Management", "🧾", "Invoice Management"),
    "invoices.management": ("Admin Panel", "Invoice Management", "🧾", "Invoice Management"),
    "admin.overview": ("System Overview", "System Overview", "📊", "System monitoring"),
    "admin.users_access": ("Users & Access", "Users & Access", "👥", "Users and access"),
    "users.pending": ("Users & Access", "Pending Requests", "🕒", "Pending requests"),
    "users.approved": ("Users & Access", "Approved Users", "✅", "Approved users"),
    "users.rejected": ("Users & Access", "Rejected Users", "❌", "Rejected users"),
    "users.blocked": ("Users & Access", "Blocked Users", "🚫", "Blocked users"),
    "users.suspended": ("Users & Access", "Suspended Users", "⏸️", "Suspended users"),
    "users.administrators": ("Users & Access", "Administrators", "👑", "Administrators"),
    "users.all": ("Users & Access", "All Registered Users", "👥", "All registered users"),
    "users.search": ("Users & Access", "User Search", "🔍", "User search"),
    "users.permissions": ("Users & Access", "Access & Permissions", "🔐", "Access and permissions"),
    "users.activity": ("Users & Access", "User Activity", "📜", "User activity"),
    "admin.source_registry": ("Source Registry", "Source Registry", "🗄️", "Source registry"),
    "sources.all": ("Source Registry", "All Sources", "🗄️", "All sources"),
    "sources.domains": ("Source Registry", "Domains", "🌐", "Domains"),
    "sources.hosts": ("Source Registry", "Hostnames & URLs", "🔗", "Hostnames and URLs"),
    "sources.subdomains": ("Source Registry", "Subdomains", "🔎", "Subdomains"),
    "sources.ipv4": ("Source Registry", "IPv4 Addresses", "4️⃣", "IPv4 addresses"),
    "sources.ipv6": ("Source Registry", "IPv6 Addresses", "6️⃣", "IPv6 addresses"),
    "sources.imported": ("Source Registry", "Imported Sources", "📥", "Imported sources"),
    "sources.discovered": ("Source Registry", "Discovered Sources", "🛰️", "Discovered sources"),
    "sources.verified": ("Source Registry", "Verified Sources", "✅", "Verified sources"),
    "sources.unverified": ("Source Registry", "Unverified Sources", "⚪", "Unverified sources"),
    "sources.rejected": ("Source Registry", "Rejected Sources", "❌", "Rejected sources"),
    "sources.duplicates": ("Source Registry", "Duplicate Records", "🧩", "Duplicate records"),
    "sources.search": ("Source Registry", "Search Sources", "🔍", "Search sources"),
    "sources.refresh": ("Source Registry", "Refresh", "↻", "Refresh sources"),
    "admin.scan_operations": ("Scan & Operations", "Scan & Operations", "🔍", "Scan operations"),
    "admin.reporting": ("Reporting & Analytics", "Reporting & Analytics", "📈", "Reporting and analytics"),
    "reports.analytics": ("Reporting & Analytics", "Analytics Dashboard", "📊", "Analytics dashboard"),
    "reports.scans": ("Reporting & Analytics", "Scan Statistics", "🔢", "Scan statistics"),
    "reports.users": ("Reporting & Analytics", "User Activity Analytics", "👥", "User activity analytics"),
    "reports.sources": ("Reporting & Analytics", "Source & Discovery Analytics", "🛰️", "Source and discovery analytics"),
    "reports.archive": ("Reporting & Analytics", "Report Archive", "🗄️", "Report archive"),
    "reports.evidence": ("Reporting & Analytics", "Image & Visual Evidence", "🖼️", "Image and visual evidence"),
    "reports.templates": ("Reporting & Analytics", "Report Templates", "📋", "Report templates"),
    "reports.exports": ("Reporting & Analytics", "Export Management", "📤", "Export management"),
    "reports.schedules": ("Reporting & Analytics", "Scheduled Reports", "🗓️", "Scheduled reports"),
    "admin.system": ("System Administration", "System Administration", "⚙️", "System administration"),
    # Scanner tools
    "scanner.image": ("Scanner Tools", "Image Scanner", "🖼️", "Image Scanner"),
    "scanner.host": ("Scanner Tools", "Host Scanner", "🌐", "Host Scanner"),
    "scanner.subdomain": ("Scanner Tools", "Subdomain Discovery", "🔎", "Subdomain Discovery"),
    "scanner.websocket": ("Scanner Tools", "WebSocket Tester", "🔌", "WebSocket Tester"),
    # Scan status
    "status.pending": ("Scan Status", "Pending", "🕒", "Pending"),
    "status.queued": ("Scan Status", "Queued", "🕒", "Queued"),
    "status.running": ("Scan Status", "Running", "🔄", "Running"),
    "status.completed": ("Scan Status", "Completed", "✅", "Completed"),
    "status.failed": ("Scan Status", "Failed", "⚠️", "Failed"),
    "status.cancelled": ("Scan Status", "Cancelled", "⛔", "Cancelled"),
    # Account status
    "status.approved": ("Account Status", "Approved", "✅", "Approved"),
    "status.rejected": ("Account Status", "Rejected", "❌", "Rejected"),
    "status.blocked": ("Account Status", "Blocked", "🚫", "Blocked"),
    "status.suspended": ("Account Status", "Suspended", "⏸️", "Suspended"),
    "status.active": ("Account Status", "Active", "🟢", "Active"),
    "status.verified": ("Account Status", "Verified", "✅", "Verified"),
    "status.unverified": ("Account Status", "Unverified", "⚪", "Unverified"),
    # Notifications
    "notifications.center": ("Notifications", "Notifications", "🔔", "Notification center"),
    "notifications.unread": ("Notifications", "Unread", "🔴", "Unread notification"),
    "notifications.read": ("Notifications", "Read", "✅", "Read notification"),
    # Invoices and payments
    "invoices.draft": ("Invoices and Payments", "Draft", "📝", "Draft invoice"),
    "invoices.unpaid": ("Invoices and Payments", "Unpaid", "🟡", "Unpaid invoice"),
    "invoices.partially_paid": ("Invoices and Payments", "Partially Paid", "🟠", "Partially paid invoice"),
    "invoices.paid": ("Invoices and Payments", "Paid", "✅", "Paid invoice"),
    "invoices.overdue": ("Invoices and Payments", "Overdue", "🔴", "Overdue invoice"),
    "invoices.cancelled": ("Invoices and Payments", "Cancelled", "⛔", "Cancelled invoice"),
    "payments.record": ("Invoices and Payments", "Payment", "💳", "Payment"),
    "payments.proof": ("Invoices and Payments", "Payment Proof", "📤", "Payment proof"),
    # Reports and exports
    "reports.pdf": ("Reports and Exports", "PDF", "📄", "PDF export"),
    "reports.txt": ("Reports and Exports", "TXT", "📝", "TXT export"),
    "reports.csv": ("Reports and Exports", "CSV", "📊", "CSV export"),
    "reports.excel": ("Reports and Exports", "Excel", "📊", "Excel export"),
    "reports.generate": ("Reports and Exports", "Generate Report", "📄", "Generate report"),
    # Security
    "security.management": ("Security", "Security & Access", "🔐", "Security management"),
    "security.denied": ("Security", "Denied", "⛔", "Access denied"),
    "security.lockdown": ("Security", "Lockdown", "🔒", "Emergency lockdown"),
    # Database and backups
    "database.management": ("Database and Backups", "Database Management", "🗄️", "Database management"),
    "backup.management": ("Database and Backups", "Backup & Recovery", "💾", "Backup and recovery"),
    "backup.create": ("Database and Backups", "Create Backup", "💾", "Create backup"),
    # Providers
    "providers.management": ("Providers", "Provider Integrations", "🔗", "Provider integrations"),
    # Errors / warnings / success
    "messages.error": ("Errors and Warnings", "Error", "❌", "Error message"),
    "messages.warning": ("Errors and Warnings", "Warning", "⚠️", "Warning message"),
    "messages.success": ("Success and Confirmation", "Success", "✅", "Success message"),
    "messages.confirm": ("Success and Confirmation", "Confirm", "✅", "Confirmation"),
    "messages.info": ("Errors and Warnings", "Information", "ℹ️", "Information message"),
    # Images and evidence
    "images.evidence": ("Image and Evidence Management", "Image Evidence", "🖼️", "Image and evidence management"),
    "images.upload": ("Image and Evidence Management", "Upload Image", "📤", "Upload image"),
    "images.gallery": ("Image and Evidence Management", "Evidence Gallery", "🖼️", "Evidence gallery"),
}

CATEGORIES = [
    "Branding",
    "Main Navigation",
    "User Panel",
    "Admin Panel",
    "System Overview",
    "Users & Access",
    "Source Registry",
    "Scan & Operations",
    "Reporting & Analytics",
    "System Administration",
    "Scanner Tools",
    "Scan Status",
    "Account Status",
    "Notifications",
    "Invoices and Payments",
    "Reports and Exports",
    "Security",
    "Database and Backups",
    "Providers",
    "Errors and Warnings",
    "Success and Confirmation",
    "Navigation and Back Buttons",
    "Image and Evidence Management",
]

# Legacy GLYPH keys map to registry keys where one exists; otherwise the static
# fallback in design.GLYPH stays authoritative.
GLYPH_TO_KEY = {
    "host": "scanner.host",
    "image": "scanner.image",
    "connection": "scanner.websocket",
    "user": "user.account",
    "history": "user.history",
    "report": "reports.pdf",
    "warning": "messages.warning",
    "denied": "security.denied",
}

_cache = {}
_loaded = False

_EMOJI_RE = re.compile(
    r"^(?:[\U0001F000-\U0001FAFF\u2600-\u27BF\u2300-\u23FF\u2B00-\u2BFF]"
    r"[\uFE0F\u200D\U0001F3FB-\U0001F3FF\u20E3\U000E0020-\U000E007F]*)+$"
)


def default_emoji(key, fallback=None):
    entry = DEFAULT_MAPPINGS.get(str(key))
    if entry:
        return entry[2]
    return fallback if fallback is not None else "📌"


def valid_emoji(value):
    text = str(value or "").strip()
    if not text or len(text) > 16:
        return False
    if any(c in text for c in ("\n", "\r", "\t")):
        return False
    return bool(_EMOJI_RE.match(text))


def _norm(row):
    return {
        "mapping_id": row.get("id"),
        "key": row.get("mapping_key"),
        "category": row.get("category"),
        "label": row.get("label"),
        "emoji": row.get("emoji"),
        "description": row.get("description"),
        "active": bool(row.get("active", 1)),
        "updated_by": row.get("updated_by"),
        "updated_at": row.get("updated_at"),
    }


def _seed_cache():
    if _cache:
        return
    for key, (category, label, mark, description) in DEFAULT_MAPPINGS.items():
        _cache[key] = {
            "mapping_id": None, "key": key, "category": category,
            "label": label, "emoji": mark, "description": description,
            "active": True, "updated_by": None, "updated_at": None,
        }


_seed_cache()


def get(key, fallback=None):
    """Resolve one mapping key with a safe fallback."""
    _seed_cache()
    item = _cache.get(str(key))
    if item and item.get("active") and valid_emoji(item.get("emoji")):
        return item["emoji"]
    return default_emoji(key, fallback)


def key_for_glyph(key):
    return GLYPH_TO_KEY.get(str(key))


def refresh_cache(mappings):
    """Replace the in-memory cache from a list of DB rows."""
    _seed_cache()
    for row in mappings or []:
        item = _norm(row)
        if item.get("key"):
            _cache[item["key"]] = item


async def ensure_defaults(db=None):
    """Seed all default mappings once.  Existing values are never overwritten."""
    db = db or await get_db()
    now = now_iso()
    for key, (category, label, mark, description) in DEFAULT_MAPPINGS.items():
        existing = await db.fetchone(
            "SELECT id FROM emoji_mappings WHERE mapping_key=?", (key,),
        )
        if not existing:
            try:
                await db.insert("emoji_mappings", {
                    "mapping_key": key, "category": category, "label": label,
                    "emoji": mark, "description": description, "active": 1,
                    "updated_by": None, "updated_at": now,
                })
            except Exception:
                pass
    await load_cache(db)


async def load_cache(db=None):
    db = db or await get_db()
    try:
        rows = await db.fetchall("SELECT * FROM emoji_mappings")
        refresh_cache(rows)
    except Exception:
        _seed_cache()
    return _cache


async def all_mappings(db=None):
    db = db or await get_db()
    await ensure_defaults(db)
    rows = await db.fetchall(
        "SELECT * FROM emoji_mappings ORDER BY category, label, mapping_key"
    )
    refresh_cache(rows)
    return [_norm(r) for r in rows]


async def search_mappings(query="", category=None, status=None, db=None):
    rows = await all_mappings(db)
    text = str(query or "").strip().lower()
    out = []
    for row in rows:
        if text and not any(
            text in str(row.get(field) or "").lower()
            for field in ("key", "label", "emoji", "description", "category")
        ):
            continue
        if category and row.get("category") != category:
            continue
        if status == "active" and not row.get("active"):
            continue
        if status == "disabled" and row.get("active"):
            continue
        out.append(row)
    return out


async def stats(db=None):
    rows = await all_mappings(db)
    keys = [r["key"] for r in rows]
    missing = [k for k in DEFAULT_MAPPINGS if k not in keys]
    active = sum(1 for r in rows if r.get("active"))
    disabled = sum(1 for r in rows if not r.get("active"))
    seen = set()
    duplicates = []
    for r in rows:
        val = (r.get("category"), r.get("emoji"))
        if val in seen and r.get("active"):
            duplicates.append(r["key"])
        seen.add(val)
    last = max((str(r.get("updated_at") or "") for r in rows), default="")
    return {
        "total": len(rows), "active": active, "disabled": disabled,
        "missing": len(missing), "missing_keys": missing,
        "conflicts": len(duplicates), "conflicting_keys": duplicates,
        "last_updated": last,
    }


async def _history(db, key, admin_id, previous, new, result="OK"):
    await db.insert("emoji_change_history", {
        "mapping_key": key, "admin_telegram_id": admin_id,
        "previous_value": previous, "new_value": new,
        "result": result, "changed_at": now_iso(),
    })


async def set_mapping(key, emoji_value=None, label=None, description=None,
                      category=None, active=None, admin_id=None):
    """Create or update one mapping.  Duplicate keys update the same record."""
    key = str(key or "").strip()
    if not key or not re.fullmatch(r"[a-z0-9_.-]{2,80}", key):
        raise ValueError("Mapping key must use lowercase letters, numbers, dot, dash or underscore.")
    if emoji_value is not None and not valid_emoji(emoji_value):
        raise ValueError("Enter one valid Telegram-compatible emoji value.")
    db = await get_db()
    await ensure_defaults(db)
    existing = await db.fetchone(
        "SELECT * FROM emoji_mappings WHERE mapping_key=?", (key,),
    )
    now = now_iso()
    if existing:
        previous = existing.get("emoji")
        data = {"updated_at": now, "updated_by": admin_id}
        if emoji_value is not None:
            data["emoji"] = str(emoji_value).strip()
        if label is not None:
            if not str(label).strip():
                raise ValueError("Label cannot be blank.")
            data["label"] = str(label).strip()[:80]
        if description is not None:
            data["description"] = str(description).strip()[:240]
        if category is not None:
            if category not in CATEGORIES:
                raise ValueError("Unknown emoji category.")
            data["category"] = category
        if active is not None:
            data["active"] = 1 if active else 0
        await db.update("emoji_mappings", data, "mapping_key=?", (key,))
        new_value = data.get("emoji", previous)
        await _history(db, key, admin_id, previous, new_value)
    else:
        default = DEFAULT_MAPPINGS.get(key)
        mark = str(emoji_value).strip() if emoji_value is not None else (
            default[2] if default else None
        )
        if not mark or not valid_emoji(mark):
            raise ValueError("Enter one valid Telegram-compatible emoji value.")
        cat = category or (default[0] if default else "System Administration")
        if cat not in CATEGORIES:
            raise ValueError("Unknown emoji category.")
        await db.insert("emoji_mappings", {
            "mapping_key": key, "category": cat,
            "label": str(label or (default[1] if default else key))[:80],
            "emoji": mark,
            "description": str(description or (default[3] if default else ""))[:240],
            "active": 1 if active is None else (1 if active else 0),
            "updated_by": admin_id, "updated_at": now,
        })
        await _history(db, key, admin_id, None, mark)
    await load_cache(db)
    from security.audit import log_audit
    await log_audit(admin_id, "emoji_mapping_changed", "emoji", key,
                    "%s -> %s" % (existing.get("emoji") if existing else None,
                                  emoji_value if emoji_value is not None else "updated"))
    return await db.fetchone(
        "SELECT * FROM emoji_mappings WHERE mapping_key=?", (key,),
    )


async def toggle_mapping(key, active, admin_id=None):
    return await set_mapping(key, active=active, admin_id=admin_id)


async def restore_defaults(admin_id=None):
    db = await get_db()
    now = now_iso()
    restored = 0
    for key, (category, label, mark, description) in DEFAULT_MAPPINGS.items():
        existing = await db.fetchone(
            "SELECT * FROM emoji_mappings WHERE mapping_key=?", (key,),
        )
        if existing:
            await db.update("emoji_mappings", {
                "emoji": mark, "label": label, "description": description,
                "category": category, "active": 1, "updated_by": admin_id,
                "updated_at": now,
            }, "mapping_key=?", (key,))
            if existing.get("emoji") != mark:
                await _history(db, key, admin_id, existing.get("emoji"), mark)
            restored += 1
        else:
            await db.insert("emoji_mappings", {
                "mapping_key": key, "category": category, "label": label,
                "emoji": mark, "description": description, "active": 1,
                "updated_by": admin_id, "updated_at": now,
            })
            await _history(db, key, admin_id, None, mark)
            restored += 1
    await load_cache(db)
    from security.audit import log_audit
    await log_audit(admin_id, "emoji_defaults_restored", "emoji", "all",
                    "Restored %d mappings" % restored)
    return restored


async def change_history(key=None, limit=50, db=None):
    db = db or await get_db()
    if key:
        return await db.fetchall(
            "SELECT * FROM emoji_change_history WHERE mapping_key=? "
            "ORDER BY id DESC LIMIT ?", (key, limit),
        )
    return await db.fetchall(
        "SELECT * FROM emoji_change_history ORDER BY id DESC LIMIT ?", (limit,),
    )


def preview_lines():
    """Preview using the actual in-memory registry."""
    return {
        "main_dashboard": [
            "%s User Panel" % get("navigation.user_panel"),
            "%s Admin Panel" % get("navigation.admin_panel"),
            "%s Help & Contact" % get("user.help"),
        ],
        "user_panel": [
            "%s Image Scanner" % get("scanner.image"),
            "%s Host Scanner" % get("scanner.host"),
            "%s Subdomain Discovery" % get("scanner.subdomain"),
            "%s WebSocket Tester" % get("scanner.websocket"),
            "%s Menu" % get("navigation.secondary_menu"),
        ],
        "admin_panel": [
            "%s Message Users" % get("admin.messages"),
            "%s Invoice Management" % get("admin.invoices"),
            "%s Features" % get("navigation.features"),
        ],
        "features_menu": [
            "%s System Overview" % get("admin.overview"),
            "%s Users & Access" % get("admin.users_access"),
            "%s Source Registry" % get("admin.source_registry"),
            "%s Scan & Operations" % get("admin.scan_operations"),
            "%s Reporting & Analytics" % get("admin.reporting"),
            "%s System Administration" % get("admin.system"),
        ],
        "scanner_results": [
            "%s Completed" % get("status.completed"),
            "%s Failed" % get("status.failed"),
            "%s Running" % get("status.running"),
        ],
        "notifications": [
            "%s Notifications" % get("notifications.center"),
            "%s Unread" % get("notifications.unread"),
        ],
        "reports": [
            "%s PDF" % get("reports.pdf"),
            "%s Excel" % get("reports.excel"),
        ],
        "invoices": [
            "%s My Invoices" % get("user.invoices"),
            "%s Paid" % get("invoices.paid"),
            "%s Overdue" % get("invoices.overdue"),
        ],
    }
