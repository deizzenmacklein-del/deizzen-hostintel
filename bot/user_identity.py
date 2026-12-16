"""Read a Telegram user's persisted identity for reports and account pages."""
from database.db import get_db


async def get_user_identity(telegram_id):
    """Return the stored identity, or a safe ID-only identity when absent."""
    identity = {
        "telegram_id": telegram_id,
        "username": None,
        "display_name": None,
        "state": None,
        "created_at": None,
        "last_activity": None,
    }
    try:
        db = await get_db()
        row = await db.fetchone(
            "SELECT telegram_id, username, display_name, state, created_at, "
            "last_activity FROM users WHERE telegram_id=?",
            (telegram_id,),
        )
    except Exception:
        row = None
    if row:
        identity.update(row)
    return identity
