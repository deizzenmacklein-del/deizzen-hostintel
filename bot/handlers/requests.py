"""User requests: stored data and administrator contact helpers.

The old request screen and conversation were deleted.  Menu v3 draws every
request screen and runs the multi-step request flow in ``bot.menu_v3``.
"""
import logging
import uuid

from config.settings import Config
from database.db import get_db, now_iso
from notifications.centre import notify_user_request  # noqa: F401 (re-exported)

logger = logging.getLogger(__name__)

MAX_REQUEST = 3500

REQUEST_CATEGORIES = [
    "GENERAL", "ACCESS", "SCANNING", "REPORT", "INVOICE", "PAYMENT",
    "TECHNICAL", "SECURITY", "ACCOUNT", "OTHER",
]


def _new_request_id():
    return "REQ-" + uuid.uuid4().hex[:10]


async def _add_history(request_id, action, actor_id=None, detail=None):
    db = await get_db()
    await db.insert("user_request_history", {
        "request_id": request_id, "action": action, "actor_telegram_id": actor_id,
        "detail": (str(detail)[:1000] if detail else None), "created_at": now_iso(),
    })


async def create_request(user_id, category, subject, description, reference=None):
    """Store one user request and its initial history entry."""
    db = await get_db()
    category = str(category or "GENERAL").strip().upper()[:40] or "GENERAL"
    subject = str(subject or "").strip()[:160]
    description = str(description or "").strip()[:MAX_REQUEST]
    if not subject:
        subject = description[:80] or "User request"
    if not description:
        raise ValueError("A request description is required.")
    request_id = _new_request_id()
    now = now_iso()
    await db.insert("user_requests", {
        "request_id": request_id, "user_telegram_id": user_id,
        "category": category, "subject": subject, "description": description,
        "reference": (str(reference)[:120] if reference else None),
        "status": "PENDING", "created_at": now, "updated_at": now,
    })
    await _add_history(request_id, "submitted", user_id, "Request submitted by user.")
    return await get_request(request_id)


async def get_request(request_id, user_id=None):
    db = await get_db()
    if user_id is not None:
        return await db.fetchone(
            "SELECT * FROM user_requests WHERE request_id=? AND user_telegram_id=?",
            (request_id, user_id),
        )
    return await db.fetchone("SELECT * FROM user_requests WHERE request_id=?", (request_id,))


async def list_user_requests(user_id, page=1, per_page=6):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    total = int((await db.fetchone(
        "SELECT COUNT(*) c FROM user_requests WHERE user_telegram_id=?", (user_id,),
    ) or {}).get("c") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT * FROM user_requests WHERE user_telegram_id=? ORDER BY id DESC LIMIT ? OFFSET ?",
        (user_id, per_page, (page - 1) * per_page),
    )
    return rows, page, pages, total


async def list_all_requests(status=None, page=1, per_page=8):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    where = ""
    params = []
    if status:
        where = " WHERE status=?"
        params.append(str(status).upper())
    total = int((await db.fetchone(
        "SELECT COUNT(*) c FROM user_requests" + where, tuple(params),
    ) or {}).get("c") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT * FROM user_requests" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
        tuple(params) + (per_page, (page - 1) * per_page),
    )
    return rows, page, pages, total


async def respond_request(request_id, actor_id, response, status="RESOLVED"):
    """Store an administrator response and notify the user."""
    db = await get_db()
    request = await get_request(request_id)
    if not request:
        raise ValueError("Request not found.")
    status = str(status or "RESOLVED").upper()
    if status not in ("PENDING", "RESOLVED", "UNRESOLVED"):
        status = "RESOLVED"
    now = now_iso()
    data = {
        "response": str(response or "").strip()[:3000] or request.get("response"),
        "status": status, "assigned_to": actor_id, "updated_at": now,
    }
    if status in ("RESOLVED", "UNRESOLVED"):
        data["resolved_at"] = now if status == "RESOLVED" else request.get("resolved_at")
    await db.update("user_requests", data, "request_id=?", (request_id,))
    await _add_history(
        request_id, "admin_response", actor_id,
        "%s: %s" % (status, str(response or "")[:500]),
    )
    try:
        from bot.menu_v3.alerts import alert_user
        await alert_user(
            request["user_telegram_id"], "request_answered",
            "Request %s %s" % (request_id, status.title()),
            str(response or "")[:240],
            "✉️ REQUEST UPDATE\n🎫 %s\n📊 %s\n💬 %s\n\n👉 Open Send Request to read the reply." % (
                request_id, status.title(), str(response or "")[:300]),
            dedupe_key="request_answered:%s:%s" % (request_id, now),
            ref_type="request", ref_id=request_id,
        )
    except Exception:
        logger.debug("request response notification skipped")
    from security.audit import log_audit
    await log_audit(actor_id, "user_request_responded", "request", request_id,
                    "%s · %s" % (status, str(response or "")[:200]))
    return await get_request(request_id)


async def request_history(request_id):
    db = await get_db()
    return await db.fetchall(
        "SELECT * FROM user_request_history WHERE request_id=? ORDER BY id", (request_id,),
    )


def configured_contact_username():
    """The configured administrator handle, or None when no real handle is set."""
    raw = str(getattr(Config, "CONTACT_USERNAME", "") or "").strip().lstrip("@")
    if not raw or raw.upper() == "YOUR_TELEGRAM_USERNAME":
        return None
    return raw


async def resolve_admin_contact():
    """The administrator a user should write to."""
    db = await get_db()
    primary = getattr(Config, "PRIMARY_OWNER_ID", 0)
    configured = configured_contact_username()
    if configured:
        if primary:
            return {"telegram_id": primary, "username": configured}
        rows = await db.fetchall(
            "SELECT telegram_id FROM administrators WHERE active=1 ORDER BY id ASC"
        )
        if rows:
            return {"telegram_id": rows[0]["telegram_id"], "username": configured}
        return {"telegram_id": None, "username": configured}
    if primary:
        row = await db.fetchone("SELECT username FROM users WHERE telegram_id=?", (primary,))
        if row and row["username"]:
            return {"telegram_id": primary, "username": str(row["username"]).lstrip("@")}
    rows = await db.fetchall(
        "SELECT a.telegram_id AS telegram_id, u.username AS username "
        "FROM administrators a LEFT JOIN users u ON u.telegram_id = a.telegram_id "
        "WHERE a.active=1 ORDER BY a.id ASC"
    )
    for row in rows:
        if row["username"]:
            return {"telegram_id": row["telegram_id"], "username": str(row["username"]).lstrip("@")}
    for row in rows:
        if row["telegram_id"]:
            return {"telegram_id": row["telegram_id"], "username": None}
    if primary:
        return {"telegram_id": primary, "username": None}
    return {"telegram_id": None, "username": None}


def contact_link(username):
    """A working Telegram profile link, or None when there is no username."""
    name = str(username or "").strip().lstrip("@")
    if not name:
        return None
    return f"https://t.me/{name}"
