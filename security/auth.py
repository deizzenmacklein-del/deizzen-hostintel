"""Authentication and authorization service."""
import logging
from config.settings import Config
from database.db import get_db, now_iso

logger = logging.getLogger(__name__)

# Permission groups
PERM_USER_MGMT = "user_management"
PERM_SECURITY = "security_monitoring"
PERM_SCAN_MGMT = "scan_management"
PERM_REPORTS = "reports_analytics"
PERM_HISTORY = "history_management"
PERM_SYSTEM = "system_operations"

ALL_PERMS = [PERM_USER_MGMT, PERM_SECURITY, PERM_SCAN_MGMT, PERM_REPORTS, PERM_HISTORY, PERM_SYSTEM]

ACCOUNT_STATES = ["PENDING", "APPROVED", "REJECTED", "SUSPENDED", "BLOCKED", "REVOKED"]

# These states always deny access, even when an administrator record is active.
DENIED_STATES = ("REJECTED", "SUSPENDED", "BLOCKED", "REVOKED")


def is_primary_owner(telegram_id):
    return telegram_id == Config.PRIMARY_OWNER_ID


def is_backup_owner(telegram_id):
    return Config.BACKUP_OWNER_ID and telegram_id == Config.BACKUP_OWNER_ID


async def get_admin(telegram_id):
    db = await get_db()
    return await db.fetchone("SELECT * FROM administrators WHERE telegram_id=? AND active=1", (telegram_id,))


async def is_admin(telegram_id):
    if is_primary_owner(telegram_id):
        return True
    # Restricted accounts cannot exercise administrator power, even if
    # an administrator record is active.
    state = await get_user_state(telegram_id)
    if state and state in DENIED_STATES:
        return False
    a = await get_admin(telegram_id)
    return a is not None


async def check_scan_access(telegram_id):
    """Return (allowed, reason) for scans, scan views and report exports.

    A restricted account never passes, even if its administrator record is
    still active.  The primary owner keeps the configured exemption.
    Administrators without a users row stay allowed when not restricted.
    """
    if is_primary_owner(telegram_id):
        return True, "ok"
    state = await get_user_state(telegram_id)
    if state in DENIED_STATES:
        return False, state.lower()
    if await is_admin(telegram_id):
        return True, "ok"
    if state is None:
        return False, "not_registered"
    if state == "APPROVED":
        return True, "ok"
    if state == "PENDING":
        return False, "pending"
    return False, "unknown"


async def has_permission(telegram_id, perm):
    if is_primary_owner(telegram_id):
        return True
    a = await get_admin(telegram_id)
    if not a:
        return False
    perms = [p for p in (a.get("permissions") or "").split(",") if p]
    return perm in perms


async def get_user(telegram_id):
    db = await get_db()
    return await db.fetchone("SELECT * FROM users WHERE telegram_id=?", (telegram_id,))


async def get_user_state(telegram_id):
    u = await get_user(telegram_id)
    if u is None:
        return None
    return u["state"]


async def create_user(telegram_id, username=None, display_name=None):
    db = await get_db()
    existing = await get_user(telegram_id)
    if existing:
        return existing
    await db.insert("users", {
        "telegram_id": telegram_id,
        "username": username,
        "display_name": display_name,
        "state": "PENDING",
        "created_at": now_iso(),
        "updated_at": now_iso(),
    })
    return await get_user(telegram_id)


async def restore_admin_on_approval(telegram_id, actor_id=None):
    """Reactivate an administrator record paused by an account restriction.

    Only a record disabled by a restriction is restored.  A record removed
    with remove_admin() keeps its removed_at value and stays removed.  This
    function never inserts a row, so an ordinary user cannot become an
    administrator here.  The previous permissions are kept as they were.
    """
    if is_primary_owner(telegram_id):
        return False
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM administrators WHERE telegram_id=? AND active=0 "
        "AND removed_at IS NULL AND is_primary_owner=0",
        (telegram_id,),
    )
    if not row:
        return False
    await db.update("administrators", {"active": 1}, "telegram_id=?", (telegram_id,))
    from security.audit import log_audit
    await log_audit(
        actor_id, "admin_restored", "user", telegram_id, row.get("permissions") or "",
    )
    return True


async def set_user_state(telegram_id, state, actor_id=None, reason=None):
    db = await get_db()
    data = {"state": state, "updated_at": now_iso()}
    if state == "APPROVED":
        data["approved_by"] = actor_id
        data["approved_at"] = now_iso()
    if state == "REJECTED":
        data["rejected_reason"] = reason
    if state == "SUSPENDED":
        data["suspended_reason"] = reason
    if state == "BLOCKED":
        data["blocked_reason"] = reason
    await db.update("users", data, "telegram_id=?", (telegram_id,))
    if state in DENIED_STATES:
        # A restricted account must not keep administrator power.  This is a
        # temporary pause: permissions stay, removed_at stays empty, so an
        # approval can restore the record.  The owner row is never touched.
        await db.update(
            "administrators",
            {"active": 0},
            "telegram_id=? AND is_primary_owner=0",
            (telegram_id,),
        )
    elif state == "APPROVED":
        await restore_admin_on_approval(telegram_id, actor_id)
    from security.audit import log_audit
    await log_audit(actor_id, f"user_state_changed:{state}", "user", telegram_id, reason)


async def can_access_user_features(telegram_id):
    state = await get_user_state(telegram_id)
    return state == "APPROVED"


async def appoint_admin(telegram_id, permissions, actor_id):
    if not is_primary_owner(actor_id):
        return False, "Only primary owner can appoint admins"
    db = await get_db()
    existing = await get_admin(telegram_id)
    if existing:
        await db.update("administrators", {
            "permissions": ",".join(permissions),
            "active": 1,
            "removed_at": None,
        }, "telegram_id=?", (telegram_id,))
    else:
        await db.insert("administrators", {
            "telegram_id": telegram_id,
            "is_primary_owner": 0,
            "is_backup_owner": 1 if is_backup_owner(telegram_id) else 0,
            "permissions": ",".join(permissions),
            "appointed_by": actor_id,
            "appointed_at": now_iso(),
            "active": 1,
        })
    from security.audit import log_audit
    await log_audit(actor_id, "admin_appointed", "user", telegram_id, ",".join(permissions))
    return True, "OK"


async def remove_admin(telegram_id, actor_id):
    if not is_primary_owner(actor_id):
        return False, "Only primary owner can remove admins"
    if is_primary_owner(telegram_id):
        return False, "Cannot remove primary owner"
    db = await get_db()
    await db.update("administrators", {"active": 0, "removed_at": now_iso()}, "telegram_id=?", (telegram_id,))
    from security.audit import log_audit
    await log_audit(actor_id, "admin_removed", "user", telegram_id)
    return True, "OK"


async def update_admin_permissions(telegram_id, permissions, actor_id):
    if not is_primary_owner(actor_id):
        return False, "Only primary owner can change permissions"
    if is_primary_owner(telegram_id):
        return False, "Cannot change owner permissions"
    db = await get_db()
    await db.update("administrators", {"permissions": ",".join(permissions)}, "telegram_id=?", (telegram_id,))
    from security.audit import log_audit
    await log_audit(actor_id, "admin_permissions_changed", "user", telegram_id, ",".join(permissions))
    return True, "OK"


async def ensure_primary_owner_record():
    """Ensure primary owner is in administrators table."""
    if not Config.PRIMARY_OWNER_ID:
        return
    db = await get_db()
    existing = await db.fetchone("SELECT * FROM administrators WHERE telegram_id=?", (Config.PRIMARY_OWNER_ID,))
    if not existing:
        await db.insert("administrators", {
            "telegram_id": Config.PRIMARY_OWNER_ID,
            "is_primary_owner": 1,
            "is_backup_owner": 0,
            "permissions": ",".join(ALL_PERMS),
            "appointed_at": now_iso(),
            "active": 1,
        })
    else:
        await db.update("administrators", {
            "is_primary_owner": 1,
            "permissions": ",".join(ALL_PERMS),
            "active": 1,
        }, "telegram_id=?", (Config.PRIMARY_OWNER_ID,))


async def ensure_backup_owner_record():
    if not Config.BACKUP_OWNER_ID:
        return
    db = await get_db()
    existing = await db.fetchone("SELECT * FROM administrators WHERE telegram_id=?", (Config.BACKUP_OWNER_ID,))
    if not existing:
        await db.insert("administrators", {
            "telegram_id": Config.BACKUP_OWNER_ID,
            "is_primary_owner": 0,
            "is_backup_owner": 1,
            "permissions": "",
            "appointed_at": now_iso(),
            "active": 1,
        })
