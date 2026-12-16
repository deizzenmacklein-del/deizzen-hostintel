"""Audit logging service."""
import logging
from database.db import get_db, now_iso

logger = logging.getLogger(__name__)


async def log_audit(actor_telegram_id, action, target_type=None, target_id=None, details=None, severity="INFO", previous_value=None, new_value=None, result="OK"):
    try:
        db = await get_db()
        await db.insert("audit_logs", {
            "timestamp": now_iso(),
            "actor_telegram_id": actor_telegram_id,
            "action": action,
            "target_type": target_type,
            "target_id": str(target_id) if target_id is not None else None,
            "details": details,
            "severity": severity,
            "previous_value": str(previous_value) if previous_value is not None else None,
            "new_value": str(new_value) if new_value is not None else None,
            "result": result,
        })
    except Exception as e:
        logger.error("Audit log failed: %s", e)


async def get_audit_logs(limit=50, offset=0, actor=None, action=None):
    db = await get_db()
    q = "SELECT * FROM audit_logs"
    params = []
    conds = []
    if actor is not None:
        conds.append("actor_telegram_id=?")
        params.append(actor)
    if action:
        conds.append("action=?")
        params.append(action)
    if conds:
        q += " WHERE " + " AND ".join(conds)
    q += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params += [limit, offset]
    return await db.fetchall(q, tuple(params))
