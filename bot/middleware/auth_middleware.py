"""Authorization middleware."""
from security.auth import is_admin, can_access_user_features, get_user_state
from security.rate_limiter import check_rate_limit
from config.settings import Config


async def check_user_access(telegram_id):
    """Return (allowed, reason)."""
    state = await get_user_state(telegram_id)
    if state is None:
        return False, "not_registered"
    if state == "PENDING":
        return False, "pending"
    if state == "REJECTED":
        return False, "rejected"
    if state == "SUSPENDED":
        return False, "suspended"
    if state == "BLOCKED":
        return False, "blocked"
    if state == "REVOKED":
        return False, "revoked"
    if state == "APPROVED":
        return True, "ok"
    return False, "unknown"


async def rate_limit_check(telegram_id, action="scan"):
    key = f"{telegram_id}:{action}"
    limit = Config.SCANS_PER_MINUTE
    return check_rate_limit(key, limit)
