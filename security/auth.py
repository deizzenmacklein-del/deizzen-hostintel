"""Authentication and authorization service."""
import logging
from datetime import datetime, timezone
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

# Phase 1 least-privilege permission set.  The original permission names stay
# valid for existing administrator records.
PERM_REQUEST_APPROVAL = "request_approval"
PERM_BLOCK_SUSPEND = "blocking_suspension"
PERM_ADMIN_MGMT = "admin_management"
PERM_SCAN_CANCEL = "scan_cancellation"
PERM_SOURCE_MGMT = "source_management"
PERM_MESSAGE_BROADCAST = "message_broadcasting"
PERM_INVOICE_MGMT = "invoice_management"
PERM_PAYMENT_REVIEW = "payment_review"
PERM_PROVIDER_CONFIG = "provider_configuration"
PERM_NOTIFICATIONS = "notifications"
PERM_AUDIT_LOGS = "audit_logs"
PERM_DATABASE_OPS = "database_operations"
PERM_BACKUPS_RECOVERY = "backups_recovery"
PERM_SYSTEM_SETTINGS = "system_settings"

ALL_PERMS = [
    PERM_USER_MGMT, PERM_SECURITY, PERM_SCAN_MGMT, PERM_REPORTS,
    PERM_HISTORY, PERM_SYSTEM, PERM_REQUEST_APPROVAL, PERM_BLOCK_SUSPEND,
    PERM_ADMIN_MGMT, PERM_SCAN_CANCEL, PERM_SOURCE_MGMT,
    PERM_MESSAGE_BROADCAST, PERM_INVOICE_MGMT, PERM_PAYMENT_REVIEW,
    PERM_PROVIDER_CONFIG, PERM_NOTIFICATIONS, PERM_AUDIT_LOGS,
    PERM_DATABASE_OPS, PERM_BACKUPS_RECOVERY, PERM_SYSTEM_SETTINGS,
]

PERMISSION_LABELS = {
    PERM_USER_MGMT: "User management",
    PERM_REQUEST_APPROVAL: "Request approval and rejection",
    PERM_BLOCK_SUSPEND: "Blocking and suspension",
    PERM_ADMIN_MGMT: "Administrator management",
    PERM_SCAN_MGMT: "Scan management",
    PERM_SCAN_CANCEL: "Scan cancellation",
    PERM_SOURCE_MGMT: "Source management",
    PERM_REPORTS: "Reports",
    PERM_MESSAGE_BROADCAST: "Message broadcasting",
    PERM_INVOICE_MGMT: "Invoice management",
    PERM_PAYMENT_REVIEW: "Payment review",
    PERM_PROVIDER_CONFIG: "Provider configuration",
    PERM_NOTIFICATIONS: "Notifications",
    PERM_AUDIT_LOGS: "Audit logs",
    PERM_DATABASE_OPS: "Database operations",
    PERM_BACKUPS_RECOVERY: "Backups and recovery",
    PERM_SYSTEM_SETTINGS: "System settings",
    PERM_SECURITY: "Security monitoring",
    PERM_SYSTEM: "System operations",
    PERM_HISTORY: "History management",
}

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
    # A suspended, blocked, rejected or revoked account must not exercise
    # administrator permissions, even if its old administrator row is active.
    state = await get_user_state(telegram_id)
    if state in DENIED_STATES:
        return False
    a = await get_admin(telegram_id)
    if not a:
        return False
    perms = [p for p in (a.get("permissions") or "").split(",") if p]
    if "*" in perms or "all" in perms:
        return True
    if perm in perms:
        return True
    # Original broad permission names cover the new fine-grained permissions.
    aliases = {
        PERM_REQUEST_APPROVAL: (PERM_USER_MGMT,),
        PERM_BLOCK_SUSPEND: (PERM_USER_MGMT,),
        PERM_SCAN_CANCEL: (PERM_SCAN_MGMT,),
        PERM_SOURCE_MGMT: (PERM_SCAN_MGMT,),
        PERM_MESSAGE_BROADCAST: (PERM_USER_MGMT,),
        PERM_INVOICE_MGMT: (PERM_REPORTS,),
        PERM_PAYMENT_REVIEW: (PERM_REPORTS,),
        PERM_PROVIDER_CONFIG: (PERM_SYSTEM,),
        PERM_NOTIFICATIONS: (PERM_USER_MGMT, PERM_SYSTEM),
        PERM_AUDIT_LOGS: (PERM_SECURITY,),
        PERM_DATABASE_OPS: (PERM_SYSTEM,),
        PERM_BACKUPS_RECOVERY: (PERM_SYSTEM,),
        PERM_SYSTEM_SETTINGS: (PERM_SYSTEM,),
        PERM_ADMIN_MGMT: (PERM_SYSTEM,),
    }
    return any(alias in perms for alias in aliases.get(perm, ()))


def _parse_expiry(value):
    if value in (None, ""):
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


async def _expire_suspension_row(row, now=None):
    """Normalize one expired SUSPENDED row to APPROVED.

    Only the SUSPENDED state can expire.  REJECTED, BLOCKED and REVOKED rows
    keep their restriction even if an old suspended_until timestamp exists.
    Permanent suspensions have no timestamp and stay suspended.
    """
    if not row or str(row.get("state") or "").upper() != "SUSPENDED":
        return row
    until = _parse_expiry(row.get("suspended_until"))
    if until is None:
        return row
    current = now or datetime.now(timezone.utc)
    if until > current:
        return row
    db = await get_db()
    now_iso_value = now_iso()
    changed = await db.update(
        "users",
        {"state": "APPROVED", "suspended_until": None, "updated_at": now_iso_value},
        "telegram_id=? AND state='SUSPENDED' AND suspended_until=?",
        (row.get("telegram_id"), row.get("suspended_until")),
    )
    if not changed:
        return await db.fetchone(
            "SELECT * FROM users WHERE telegram_id=?", (row.get("telegram_id"),),
        ) or row
    # Expiry follows the same approval transition as an explicit approval:
    # an administrator record paused by the suspension becomes active again.
    try:
        await restore_admin_on_approval(row.get("telegram_id"), None)
    except Exception as exc:
        logger.debug("suspension expiry admin restore skipped: %s", exc)
    try:
        await db.insert("account_status_history", {
            "user_telegram_id": row.get("telegram_id"),
            "previous_state": "SUSPENDED",
            "new_state": "APPROVED",
            "actor_telegram_id": None,
            "reason": "Suspension expired at %s" % str(row.get("suspended_until")),
            "created_at": now_iso_value,
        })
        await log_user_activity(
            row.get("telegram_id"), "account_status_changed",
            detail="SUSPENDED -> APPROVED · suspension expired at %s" % str(
                row.get("suspended_until")),
            reference="APPROVED",
        )
    except Exception as exc:
        logger.debug("suspension expiry history skipped: %s", exc)
    from security.audit import log_audit
    await log_audit(
        None, "suspension_expired", "user", row.get("telegram_id"),
        "Expired at %s; access restored to APPROVED" % str(row.get("suspended_until")),
    )
    return await db.fetchone(
        "SELECT * FROM users WHERE telegram_id=?", (row.get("telegram_id"),),
    )


async def expire_suspensions(now=None, telegram_id=None):
    """Apply the suspension expiry policy to one user or all users."""
    db = await get_db()
    params = []
    sql = "SELECT * FROM users WHERE state='SUSPENDED' AND suspended_until IS NOT NULL AND suspended_until<>''"
    if telegram_id is not None:
        sql += " AND telegram_id=?"
        params.append(telegram_id)
    rows = await db.fetchall(sql, tuple(params))
    changed = 0
    for row in rows:
        before = str(row.get("state") or "")
        after = await _expire_suspension_row(row, now=now)
        if str(after.get("state") or "") != before:
            changed += 1
    return changed


async def get_user(telegram_id):
    db = await get_db()
    row = await db.fetchone("SELECT * FROM users WHERE telegram_id=?", (telegram_id,))
    return await _expire_suspension_row(row)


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
        "last_activity": now_iso(),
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


async def set_user_state(telegram_id, state, actor_id=None, reason=None,
                         suspended_until=None):
    db = await get_db()
    data = {"state": state, "updated_at": now_iso(), "last_activity": now_iso()}
    if state == "APPROVED":
        data["approved_by"] = actor_id
        data["approved_at"] = now_iso()
    if state == "REJECTED":
        data["rejected_reason"] = reason
    if state == "SUSPENDED":
        data["suspended_reason"] = reason
        data["suspended_until"] = suspended_until
    else:
        data["suspended_until"] = None
    if state == "BLOCKED":
        data["blocked_reason"] = reason
    previous = await get_user_state(telegram_id)
    await db.update("users", data, "telegram_id=?", (telegram_id,))
    try:
        await db.insert("account_status_history", {
            "user_telegram_id": telegram_id,
            "previous_state": previous,
            "new_state": state,
            "actor_telegram_id": actor_id,
            "reason": reason,
            "created_at": now_iso(),
        })
        await log_user_activity(
            telegram_id, "account_status_changed",
            detail="%s -> %s%s" % (
                previous or "-", state,
                (" · " + str(reason)) if reason else "",
            ),
            reference=state,
        )
    except Exception as e:
        logger.debug("status history skipped: %s", e)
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


async def extend_suspension(telegram_id, until_iso, actor_id, reason=None):
    """Extend an existing suspension to a new expiry timestamp."""
    if telegram_id == Config.PRIMARY_OWNER_ID:
        return False, "The primary owner account is protected."
    await expire_suspensions(telegram_id=telegram_id)
    db = await get_db()
    user = await db.fetchone(
        "SELECT state FROM users WHERE telegram_id=?", (telegram_id,),
    )
    if not user:
        return False, "User not found."
    if str(user.get("state") or "").upper() != "SUSPENDED":
        return False, "This account is not suspended."
    now = now_iso()
    await db.update("users", {
        "suspended_until": until_iso, "updated_at": now,
    }, "telegram_id=?", (telegram_id,))
    note = reason or ("Suspension extended to %s" % str(until_iso)[:19])
    try:
        await db.insert("account_status_history", {
            "user_telegram_id": telegram_id,
            "previous_state": "SUSPENDED",
            "new_state": "SUSPENDED",
            "actor_telegram_id": actor_id,
            "reason": note,
            "created_at": now,
        })
        await log_user_activity(
            telegram_id, "account_status_changed",
            detail="SUSPENDED extended · %s" % note, reference="SUSPENDED",
        )
    except Exception as e:
        logger.debug("suspension history skipped: %s", e)
    from security.audit import log_audit
    await log_audit(actor_id, "suspension_extended", "user", telegram_id,
                    "until=%s" % until_iso)
    return True, "Suspension extended to %s." % str(until_iso)[:19]


async def can_access_user_features(telegram_id):
    state = await get_user_state(telegram_id)
    return state == "APPROVED"


async def log_user_activity(user_telegram_id, activity_type, detail=None,
                            reference=None, created_at=None):
    """Append one account-level activity record."""
    if not user_telegram_id:
        return None
    db = await get_db()
    try:
        return await db.insert("user_activity", {
            "user_telegram_id": user_telegram_id,
            "activity_type": activity_type,
            "detail": (str(detail)[:1000] if detail else None),
            "reference": (str(reference)[:200] if reference else None),
            "created_at": created_at or now_iso(),
        })
    except Exception as e:
        logger.debug("user activity skipped: %s", e)
        return None

async def update_last_activity(telegram_id):
    """Touch the user's last_activity timestamp."""
    if not telegram_id:
        return False
    db = await get_db()
    try:
        await db.update("users", {"last_activity": now_iso(), "updated_at": now_iso()},
                        "telegram_id=?", (telegram_id,))
        return True
    except Exception as e:
        logger.debug("last_activity update skipped: %s", e)
        return False



async def appoint_admin(telegram_id, permissions, actor_id, role=None):
    if not is_primary_owner(actor_id):
        return False, "Only primary owner can appoint admins"
    if is_primary_owner(telegram_id):
        return False, "Primary owner access is protected"
    permissions = [p for p in (permissions or []) if p]
    unknown = [p for p in permissions if p not in ALL_PERMS]
    if unknown:
        return False, "Unknown permission: %s" % ", ".join(unknown)
    db = await get_db()
    existing = await db.fetchone(
        "SELECT * FROM administrators WHERE telegram_id=?", (telegram_id,),
    )
    assigned_role = role or (
        "backup_owner" if is_backup_owner(telegram_id) else "delegated"
    )
    if existing:
        if existing.get("is_primary_owner"):
            return False, "Primary owner access is protected"
        await db.update("administrators", {
            "permissions": ",".join(permissions),
            "role": assigned_role,
            "active": 1,
            "removed_at": None,
        }, "telegram_id=?", (telegram_id,))
    else:
        await db.insert("administrators", {
            "telegram_id": telegram_id,
            "is_primary_owner": 0,
            "is_backup_owner": 1 if assigned_role == "backup_owner" else 0,
            "role": assigned_role,
            "permissions": ",".join(permissions),
            "appointed_by": actor_id,
            "appointed_at": now_iso(),
            "active": 1,
        })
    from security.audit import log_audit
    await log_audit(actor_id, "admin_appointed", "user", telegram_id,
                    "%s · %s" % (assigned_role, ",".join(permissions)))
    return True, "OK"


async def assign_admin_role(telegram_id, role, actor_id):
    allowed_roles = ("primary_owner", "backup_owner", "delegated")
    if role not in allowed_roles:
        return False, "Unknown administrator role."
    if not is_primary_owner(actor_id):
        return False, "Only primary owner can assign administrator roles"
    if telegram_id == Config.PRIMARY_OWNER_ID:
        return False, "Primary owner access is protected"
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM administrators WHERE telegram_id=?", (telegram_id,),
    )
    if not row:
        return False, "Administrator not found"
    if row.get("is_primary_owner"):
        return False, "Primary owner access is protected"
    await db.update("administrators", {
        "role": role,
        "is_backup_owner": 1 if role == "backup_owner" else 0,
    }, "telegram_id=?", (telegram_id,))
    from security.audit import log_audit
    await log_audit(actor_id, "admin_role_changed", "user", telegram_id, role)
    return True, "OK"


async def remove_admin(telegram_id, actor_id):
    if not is_primary_owner(actor_id):
        return False, "Only primary owner can remove admins"
    if is_primary_owner(telegram_id):
        return False, "Cannot remove primary owner"
    db = await get_db()
    row = await db.fetchone("SELECT is_primary_owner FROM administrators WHERE telegram_id=?", (telegram_id,))
    if row and row.get("is_primary_owner"):
        return False, "Primary owner access is protected"
    await db.update("administrators", {"active": 0, "removed_at": now_iso()}, "telegram_id=?", (telegram_id,))
    from security.audit import log_audit
    await log_audit(actor_id, "admin_removed", "user", telegram_id)
    return True, "OK"


async def update_admin_permissions(telegram_id, permissions, actor_id):
    if not is_primary_owner(actor_id):
        return False, "Only primary owner can change permissions"
    if is_primary_owner(telegram_id):
        return False, "Cannot change owner permissions"
    permissions = [p for p in (permissions or []) if p]
    unknown = [p for p in permissions if p not in ALL_PERMS]
    if unknown:
        return False, "Unknown permission: %s" % ", ".join(unknown)
    db = await get_db()
    row = await db.fetchone("SELECT is_primary_owner FROM administrators WHERE telegram_id=?", (telegram_id,))
    if row and row.get("is_primary_owner"):
        return False, "Primary owner access is protected"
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
