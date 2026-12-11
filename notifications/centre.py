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
    REGISTERED_HOSTS: ("\U0001f5c2\ufe0f", "Registered Hosts"),
    USER_REQUESTS: ("\U0001f4dd", "User Requests"),
    DISCOVERY_UPDATES: ("\U0001f310", "Discovery Updates"),
    SYSTEM: ("\u2699\ufe0f", "System Notifications"),
}

CATEGORY_ORDER = (REGISTERED_HOSTS, USER_REQUESTS, DISCOVERY_UPDATES, SYSTEM)

# Event glyphs, so one event reads the same everywhere.
EVENT_GLYPHS = {
    "host_registered": "\U0001f5c2\ufe0f",
    "host_updated": "\U0001f504",
    "request_received": "\U0001f4dd",
    "request_answered": "\u2705",
    "discovery_started": "\U0001f9ed",
    "discovery_completed": "\U0001f310",
    "scan_failed": "\u26a0\ufe0f",
    "scan_cancelled": "\U0001f6d1",
    "system": "\u2699\ufe0f",
}

DEFAULT_EVENT_GLYPH = "\u2022"


def category_title(category):
    return CATEGORIES.get(category, (DEFAULT_EVENT_GLYPH, "Notifications"))[1]


def category_glyph(category):
    return CATEGORIES.get(category, (DEFAULT_EVENT_GLYPH, ""))[0]


def event_glyph(event):
    return EVENT_GLYPHS.get(str(event or ""), DEFAULT_EVENT_GLYPH)


async def add(owner_telegram_id, category, event, subject=None, detail=None, dedupe_key=None):
    """Store one notification.  Returns True when a new row was created."""
    if category not in CATEGORIES:
        raise ValueError("unknown notification category: %s" % category)
    db = await get_db()
    if dedupe_key is not None:
        existing = await db.fetchone(
            "SELECT id FROM notifications WHERE owner_telegram_id=? AND dedupe_key=?",
            (owner_telegram_id, dedupe_key),
        )
        if existing:
            return False
    try:
        await db.insert("notifications", {
            "owner_telegram_id": owner_telegram_id,
            "category": category,
            "event": event,
            "subject": subject,
            "detail": detail,
            "created_at": now_iso(),
            "read_at": None,
            "dedupe_key": dedupe_key,
        })
    except Exception:
        # A duplicate event raced with another writer.
        return False
    return True


async def list_for(owner_telegram_id, category=None, limit=20):
    db = await get_db()
    if category:
        return await db.fetchall(
            "SELECT * FROM notifications WHERE owner_telegram_id=? AND category=? ORDER BY id DESC LIMIT ?",
            (owner_telegram_id, category, limit),
        )
    return await db.fetchall(
        "SELECT * FROM notifications WHERE owner_telegram_id=? ORDER BY id DESC LIMIT ?",
        (owner_telegram_id, limit),
    )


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
    )


async def notify_discovery_completed(owner_telegram_id, domain, confirmed, checked):
    return await add(
        owner_telegram_id, DISCOVERY_UPDATES, "discovery_completed",
        subject=domain,
        detail="%d live of %d checked" % (confirmed, checked),
        dedupe_key="discovery:%s:%s" % (str(domain).lower(), checked),
    )


async def notify_user_request(owner_telegram_id, subject, detail=None):
    return await add(
        owner_telegram_id, USER_REQUESTS, "request_received",
        subject=subject, detail=detail,
    )


async def notify_system(owner_telegram_id, event, subject=None, detail=None):
    return await add(owner_telegram_id, SYSTEM, event, subject=subject, detail=detail)
