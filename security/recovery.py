"""Backup-owner recovery takeover helpers."""
import os
import hmac
import hashlib
from pathlib import Path
from config.settings import Config
from database.db import get_db, now_iso
from security.auth import is_backup_owner, is_primary_owner, ALL_PERMS, get_admin
from cryptography.fernet import Fernet


def _key_path():
    return Path(os.getenv("RECOVERY_KEY_FILE", "data/recovery.key"))


def get_or_create_recovery_key():
    p = _key_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.exists():
        return p.read_bytes().strip()
    key = Fernet.generate_key()
    p.write_bytes(key)
    try:
        os.chmod(p, 0o600)
    except Exception:
        pass
    return key


def encrypt_recovery_material(material: str) -> bytes:
    return Fernet(get_or_create_recovery_key()).encrypt(material.encode("utf-8"))


def decrypt_recovery_material(token: bytes) -> str:
    return Fernet(get_or_create_recovery_key()).decrypt(token).decode("utf-8")


def verify_recovery_code(provided: str) -> bool:
    expected = Config.RECOVERY_CODE
    if not expected or not provided:
        return False
    return hmac.compare_digest(provided.strip(), expected.strip())


async def _ensure_recovery_row():
    db = await get_db()
    row = await db.fetchone("SELECT * FROM recovery_state WHERE id=1")
    if not row:
        await db.insert("recovery_state", {"id": 1, "recovery_code_replacement_required": 0})
    return await db.fetchone("SELECT * FROM recovery_state WHERE id=1")


async def recovery_code_replacement_required():
    row = await _ensure_recovery_row()
    return bool(row and row.get("recovery_code_replacement_required"))


async def perform_recovery(backup_owner_telegram_id, recovery_code, bot=None):
    """Transfer primary ownership to the registered backup owner."""
    if not is_backup_owner(backup_owner_telegram_id):
        return False, "not registered backup owner"
    if not verify_recovery_code(recovery_code):
        db = await get_db()
        await db.insert("recovery_events", {
            "backup_owner_id": backup_owner_telegram_id,
            "timestamp": now_iso(),
            "success": 0,
            "notes": "invalid recovery code",
        })
        from security.audit import log_audit
        await log_audit(backup_owner_telegram_id, "recovery_failed", "system", "ownership", "invalid code", "HIGH")
        return False, "invalid recovery code"
    row = await _ensure_recovery_row()
    if row and row.get("recovery_code_used_at"):
        # Prevent reuse of a code after successful takeover.
        return False, "recovery code already used; replacement required"
    db = await get_db()
    old_primary = Config.PRIMARY_OWNER_ID
    # Transfer ownership in DB.
    if old_primary:
        await db.update("administrators", {"is_primary_owner": 0, "active": 0, "removed_at": now_iso()}, "telegram_id=?", (old_primary,))
    existing = await get_admin(backup_owner_telegram_id)
    if existing:
        await db.update("administrators", {
            "is_primary_owner": 1,
            "is_backup_owner": 1,
            "permissions": ",".join(ALL_PERMS),
            "active": 1,
            "removed_at": None,
        }, "telegram_id=?", (backup_owner_telegram_id,))
    else:
        await db.insert("administrators", {
            "telegram_id": backup_owner_telegram_id,
            "is_primary_owner": 1,
            "is_backup_owner": 1,
            "permissions": ",".join(ALL_PERMS),
            "appointed_at": now_iso(),
            "active": 1,
        })
    # Record encrypted recovery material marker.
    material = f"takeover:{old_primary}->{backup_owner_telegram_id}:{now_iso()}"
    encrypted = encrypt_recovery_material(material)
    await db.execute(
        "INSERT INTO system_settings (key, value, updated_at) VALUES (?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        ("recovery_material", encrypted.decode("utf-8"), now_iso()),
    )
    await db.update("recovery_state", {
        "recovery_code_used_at": now_iso(),
        "recovery_code_replacement_required": 1,
        "last_takeover_at": now_iso(),
        "last_takeover_by": backup_owner_telegram_id,
    }, "id=1")
    await db.insert("recovery_events", {
        "backup_owner_id": backup_owner_telegram_id,
        "timestamp": now_iso(),
        "success": 1,
        "notes": "ownership transferred",
    })
    from security.audit import log_audit
    await log_audit(backup_owner_telegram_id, "recovery_takeover", "system", "ownership", f"{old_primary}->{backup_owner_telegram_id}", "HIGH")
    # Notify old primary if possible.
    if bot is not None and old_primary:
        try:
            await bot.send_message(chat_id=old_primary, text="Ownership takeover completed by backup owner. Recovery code must be replaced.")
        except Exception:
            pass
    return True, "Recovery takeover completed; replace recovery code now"
