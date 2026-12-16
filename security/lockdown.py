"""Emergency lockdown and recovery-control helpers."""
import logging
from database.db import get_db, now_iso
from security.auth import is_primary_owner

logger = logging.getLogger(__name__)


async def _ensure_lockdown_row():
    db = await get_db()
    row = await db.fetchone("SELECT * FROM lockdown_state WHERE id=1")
    if not row:
        await db.insert("lockdown_state", {"id": 1, "active": 0})
    return await db.fetchone("SELECT * FROM lockdown_state WHERE id=1")


async def is_lockdown_active():
    row = await _ensure_lockdown_row()
    return bool(row and row.get("active"))


async def activate_lockdown(actor_id, reason="manual", auto=False):
    if not is_primary_owner(actor_id):
        return False, "Only primary owner can activate lockdown"
    db = await get_db()
    await _ensure_lockdown_row()
    await db.update("lockdown_state", {
        "active": 1,
        "activated_by": actor_id,
        "activated_at": now_iso(),
        "reason": reason,
        "auto_triggered": 1 if auto else 0,
        "released_by": None,
        "released_at": None,
    }, "id=1")
    # Pause pending background jobs.
    await db.execute("UPDATE background_jobs SET status='PAUSED' WHERE status IN ('PENDING','QUEUED')")
    from security.audit import log_audit
    await log_audit(actor_id, "lockdown_activated", "system", "lockdown", reason, "HIGH")
    return True, "Lockdown activated"


async def release_lockdown(actor_id):
    if not is_primary_owner(actor_id):
        return False, "Only primary owner can release lockdown"
    db = await get_db()
    await _ensure_lockdown_row()
    await db.update("lockdown_state", {
        "active": 0,
        "released_by": actor_id,
        "released_at": now_iso(),
    }, "id=1")
    # Requeue paused jobs only when no cancellation was requested.
    now = now_iso()
    await db.execute(
        "UPDATE background_jobs SET status='CANCELLED', finished_at=COALESCE(finished_at, ?), "
        "error=COALESCE(error, 'cancelled during lockdown') "
        "WHERE status='PAUSED' AND COALESCE(cancel_requested,0)=1",
        (now,),
    )
    await db.execute(
        "UPDATE background_jobs SET status='PENDING' WHERE status='PAUSED' "
        "AND COALESCE(cancel_requested,0)=0"
    )
    from security.audit import log_audit
    await log_audit(actor_id, "lockdown_released", "system", "lockdown", None, "HIGH")
    return True, "Lockdown released"


async def auto_lockdown_if_needed(actor_id=None):
    """Simple protective trigger based on recent high-severity alerts/outages."""
    if await is_lockdown_active():
        return False, "already active"
    db = await get_db()
    row = await db.fetchone("SELECT COUNT(*) c FROM alerts WHERE severity='HIGH' AND created_at >= datetime('now','-1 hour')")
    high = row["c"] if row else 0
    from config.settings import Config
    if high >= Config.EMERGENCY_THRESHOLD:
        await activate_lockdown(actor_id or Config.PRIMARY_OWNER_ID, reason="automatic protective trigger", auto=True)
        return True, "auto lockdown activated"
    return False, "threshold not reached"


async def user_actions_allowed(telegram_id):
    if is_primary_owner(telegram_id):
        return True
    if await is_lockdown_active():
        return False
    return True
