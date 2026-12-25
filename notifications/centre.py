"""Notifications Centre: stored events, grouped by category.

The centre keeps host acknowledgements, user requests, discovery updates and
system events out of the main page.  Every row belongs to one owner and one
category, and the same event is never stored twice.
"""
from database.db import get_db, now_iso

REGISTERED_HOSTS = "REGISTERED_HOSTS"
USER_REQUESTS = "USER_REQUESTS"
DISCOVERY_UPDATES = "DISCOVERY_UPDATES"
SYSTEM = "SYSTEM"

# Glyph, title and order of each category.
CATEGORIES = {
    REGISTERED_HOSTS: ("🗂️", "Registered Hosts"),
    USER_REQUESTS: ("📝", "Access Requests"),
    DISCOVERY_UPDATES: ("🌐", "Discovery Updates"),
    SYSTEM: ("⚙️", "System Notifications"),
}

CATEGORY_ORDER = (REGISTERED_HOSTS, USER_REQUESTS, DISCOVERY_UPDATES, SYSTEM)

# Event glyphs, so one event reads the same everywhere.
EVENT_GLYPHS = {
    "host_registered": "🗂️",
    "host_updated": "🔄",
    "request_received": "📝",
    "request_answered": "✅",
    "discovery_started": "🧭",
    "discovery_completed": "🌐",
    "scan_completed": "✅",
    "scan_failed": "⚠️",
    "scan_cancelled": "🛑",
    "report_ready": "📄",
    "image_completed": "🖼️",
    "image_failed": "⚠️",
    "image_cancelled": "🛑",
    "admin_message": "📩",
    "isp_ledger_finding": "🔎",
    "invoice_issued": "🧾",
    "invoice_cancelled": "🛑",
    "invoice_paid": "✅",
    "payment_recorded": "💳",
    "payment_proof_submitted": "📤",
    "payment_proof_approved": "✅",
    "payment_proof_rejected": "❌",
    "system": "⚙️",
}

DEFAULT_EVENT_GLYPH = "•"

# Automatic events map to the policies an administrator controls in
# Notification Management.  A disabled policy suppresses that event.
POLICY_BY_EVENT = {
    "scan_completed": "scan_completion",
    "scan_failed": "scan_completion",
    "scan_cancelled": "scan_completion",
    "discovery_completed": "discovery_completion",
    "discovery_started": "discovery_completion",
    "request_received": "admin_new_request",
    "request_answered": "approval",
    "image_completed": "scan_completion",
    "image_failed": "scan_completion",
    "image_cancelled": "scan_completion",
    "admin_message": "admin_message",
    "invoice_issued": "invoice_issued",
    "payment_recorded": "payment_status",
    "payment_proof_submitted": "admin_payment_proof",
    "payment_proof_approved": "payment_status",
    "payment_proof_rejected": "payment_status",
}

# Policy keys an administrator can toggle directly with an event of the same
# name (for example admin_scan_failed or admin_security_event).
POLICY_KEYS = {
    "registration_received", "approval", "rejection", "blocking",
    "suspension", "scan_completion", "discovery_completion",
    "report_availability", "invoice_issued", "payment_status",
    "admin_message", "admin_new_registration", "admin_pending_approval",
    "admin_scan_failed", "admin_report_failed", "admin_import_failed",
    "admin_new_request", "admin_payment_proof", "admin_invoice_event",
    "admin_provider_failure", "admin_backup_failure", "admin_security_event",
}


async def policy_enabled(policy_key, default=True):
    """True unless an administrator stored an explicit disabled policy."""
    if not policy_key:
        return True
    db = await get_db()
    try:
        row = await db.fetchone(
            "SELECT enabled FROM notification_policies WHERE policy_key=?",
            (policy_key,),
        )
    except Exception:
        return default
    if not row:
        return default
    return bool(row.get("enabled"))


def category_title(category):
    return CATEGORIES.get(category, (DEFAULT_EVENT_GLYPH, "Notifications"))[1]


def category_glyph(category):
    return CATEGORIES.get(category, (DEFAULT_EVENT_GLYPH, ""))[0]


def event_glyph(event):
    return EVENT_GLYPHS.get(str(event or ""), DEFAULT_EVENT_GLYPH)


async def notify_scan_lifecycle(owner_telegram_id, job_id, scan_type, target,
                                status):
    """Store one deduped completion/failure/cancel event for a scan job."""
    st = str(status or "").upper()
    label = {
        "HOST_SCAN": "Host scan", "DISCOVERY": "Subdomain discovery",
        "PORT_SCAN": "Port scan", "SNI_SCAN": "TLS/SNI analysis",
        "WS_TEST": "WebSocket test",
    }.get(str(scan_type or "").upper(), "Scan")
    if st in ("COMPLETED", "SUCCESS", "PARTIAL", "NO_TARGETS"):
        if str(scan_type or "").upper() == "DISCOVERY":
            return False
        event = "scan_completed"
        subject = str(target or job_id)
        detail = "%s complete · report ready · %s" % (label, job_id)
    elif st in ("CANCELLED", "CANCELED"):
        event = "scan_cancelled"
        subject = str(target or job_id)
        detail = "%s cancelled · %s" % (label, job_id)
    else:
        event = "scan_failed"
        subject = str(target or job_id)
        detail = "%s failed · %s" % (label, job_id)
    category = DISCOVERY_UPDATES if str(scan_type or "").upper() == "DISCOVERY" else SYSTEM
    return await add(
        owner_telegram_id, category, event, subject=subject, detail=detail,
        dedupe_key="%s:%s" % (event, job_id),
        ref_type="scan", ref_id=str(job_id or ""),
    )


async def notify_image_lifecycle(owner_telegram_id, scan_id, filename, status):
    """Store one deduped Image Scanner lifecycle event."""
    if not owner_telegram_id or not scan_id:
        return False
    st = str(status or "").upper()
    if st in ("CANCELLED", "CANCELED"):
        event, word = "image_cancelled", "Image scan cancelled"
    elif st in ("FAILED", "ERROR"):
        event, word = "image_failed", "Image scan failed"
    else:
        event, word = "image_completed", "Image scan complete"
    return await add(
        owner_telegram_id, SYSTEM, event,
        subject=str(filename or scan_id),
        detail="%s · report ready · %s" % (word, scan_id),
        dedupe_key="%s:%s" % (event, scan_id),
        ref_type="image", ref_id=str(scan_id or ""),
    )


async def add(owner_telegram_id, category, event, subject=None, detail=None, dedupe_key=None, ref_type=None, ref_id=None):
    """Store one notification.  Returns True when a new row was created."""
    if category not in CATEGORIES:
        raise ValueError("unknown notification category: %s" % category)
    event_key = str(event or "")
    policy_key = POLICY_BY_EVENT.get(event_key)
    if not policy_key and event_key in POLICY_KEYS:
        policy_key = event_key
    if not await policy_enabled(policy_key):
        return False
    db = await get_db()
    if dedupe_key is not None:
        existing = await db.fetchone(
            "SELECT id FROM notifications WHERE owner_telegram_id=? AND dedupe_key=?",
            (owner_telegram_id, dedupe_key),
        )
        if existing:
            return False
    try:
        row = {
            "owner_telegram_id": owner_telegram_id,
            "category": category,
            "event": event,
            "subject": subject,
            "detail": detail,
            "created_at": now_iso(),
            "read_at": None,
            "dedupe_key": dedupe_key,
        }
        if ref_type:
            row["ref_type"] = str(ref_type)[:40]
        if ref_id:
            row["ref_id"] = str(ref_id)[:120]
        await db.insert("notifications", row)
    except Exception:
        # A duplicate event raced with another writer.
        return False
    return True


async def list_for(owner_telegram_id, category=None, limit=20, offset=0, unread_only=False):
    db = await get_db()
    where = "owner_telegram_id=?"
    params = [owner_telegram_id]
    if category:
        where += " AND category=?"
        params.append(category)
    if unread_only:
        where += " AND read_at IS NULL"
    params += [int(limit), int(offset or 0)]
    return await db.fetchall(
        "SELECT * FROM notifications WHERE " + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
        tuple(params),
    )


async def count_for(owner_telegram_id, category=None, unread_only=False):
    db = await get_db()
    where = "owner_telegram_id=?"
    params = [owner_telegram_id]
    if category:
        where += " AND category=?"
        params.append(category)
    if unread_only:
        where += " AND read_at IS NULL"
    row = await db.fetchone("SELECT COUNT(*) c FROM notifications WHERE " + where, tuple(params))
    return int((row or {}).get("c") or 0)


async def get(owner_telegram_id, notification_id):
    db = await get_db()
    return await db.fetchone(
        "SELECT * FROM notifications WHERE id=? AND owner_telegram_id=?",
        (notification_id, owner_telegram_id),
    )


async def mark_one(owner_telegram_id, notification_id):
    db = await get_db()
    await db.execute(
        "UPDATE notifications SET read_at=? WHERE id=? AND owner_telegram_id=? AND read_at IS NULL",
        (now_iso(), notification_id, owner_telegram_id),
    )
    await db.conn.commit()
    return await get(owner_telegram_id, notification_id)


async def unread_counts(owner_telegram_id):
    """Unread count per category, with a zero for every category."""
    db = await get_db()
    rows = await db.fetchall(
        "SELECT category, COUNT(*) c FROM notifications WHERE owner_telegram_id=? AND read_at IS NULL GROUP BY category",
        (owner_telegram_id,),
    )
    counts = {category: 0 for category in CATEGORY_ORDER}
    for row in rows:
        if row["category"] in counts:
            counts[row["category"]] = row["c"]
    return counts


async def total_unread(owner_telegram_id):
    return sum((await unread_counts(owner_telegram_id)).values())


async def mark_read(owner_telegram_id, category=None):
    """Mark one category, or the whole centre, as read."""
    db = await get_db()
    if category:
        await db.execute(
            "UPDATE notifications SET read_at=? WHERE owner_telegram_id=? AND category=? AND read_at IS NULL",
            (now_iso(), owner_telegram_id, category),
        )
    else:
        await db.execute(
            "UPDATE notifications SET read_at=? WHERE owner_telegram_id=? AND read_at IS NULL",
            (now_iso(), owner_telegram_id),
        )
    await db.conn.commit()


async def notify_host_registered(owner_telegram_id, host, number=None):
    return await add(
        owner_telegram_id, REGISTERED_HOSTS, "host_registered",
        subject=host,
        detail=("#%s" % number) if number is not None else None,
        dedupe_key="host_registered:%s" % str(host).lower(),
        ref_type="host", ref_id=str(host or ""),
    )


async def notify_discovery_completed(owner_telegram_id, domain, confirmed, checked, job_id=None):
    """One notification per discovery job; a repeat run has a new job ID."""
    key = str(job_id).strip() if job_id else str(domain).lower()
    return await add(
        owner_telegram_id, DISCOVERY_UPDATES, "discovery_completed",
        subject=domain,
        detail="%d live of %d checked" % (confirmed, checked),
        dedupe_key="discovery:%s" % key,
        ref_type="scan", ref_id=str(job_id or ""),
    )


async def notify_user_request(owner_telegram_id, subject, detail=None, request_id=None):
    return await add(
        owner_telegram_id, USER_REQUESTS, "request_received",
        subject=subject, detail=detail,
        ref_type="request" if request_id else None,
        ref_id=str(request_id) if request_id else None,
    )


async def notify_system(owner_telegram_id, event, subject=None, detail=None, ref_type=None, ref_id=None):
    return await add(
        owner_telegram_id, SYSTEM, event, subject=subject, detail=detail,
        ref_type=ref_type, ref_id=ref_id,
    )
