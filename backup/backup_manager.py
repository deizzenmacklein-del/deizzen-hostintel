"""Backup creation, verification and retention."""
import os
import shutil
import hashlib
import sqlite3
from pathlib import Path
from datetime import datetime, timezone, timedelta
from config.settings import Config
from database.db import get_db, now_iso


async def create_backup():
    os.makedirs(Config.BACKUP_DIR, exist_ok=True)
    db_path = Config.DATABASE_PATH
    fname = f"backup_{now_iso().replace(':', '-')}.db"
    dest = os.path.join(Config.BACKUP_DIR, fname)
    try:
        shutil.copy2(db_path, dest)
        # verify SQLite integrity
        conn = sqlite3.connect(dest)
        try:
            cur = conn.execute("PRAGMA integrity_check")
            check = cur.fetchone()
            if not (check and check[0] == "ok"):
                raise RuntimeError(f"integrity check failed: {check}")
        finally:
            conn.close()
        size = os.path.getsize(dest)
        checksum = sha256_file(dest)
        db = await get_db()
        await db.insert("backups", {
            "filename": fname,
            "path": dest,
            "created_at": now_iso(),
            "size_bytes": size,
            "verified": 1,
            "checksum": checksum,
        })
        await apply_retention()
        return True, fname, None
    except Exception as e:
        try:
            db = await get_db()
            await db.insert("backups", {
                "filename": fname,
                "path": dest,
                "created_at": now_iso(),
                "size_bytes": 0,
                "verified": 0,
                "checksum": "",
            })
        except Exception:
            pass
        return False, fname, str(e)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


async def apply_retention():
    db = await get_db()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=Config.BACKUP_RETENTION_DAYS)).isoformat()
    rows = await db.fetchall("SELECT * FROM backups WHERE created_at < ?", (cutoff,))
    for r in rows:
        try:
            if os.path.exists(r["path"]):
                os.remove(r["path"])
        except Exception:
            pass
        await db.delete("backups", "id=?", (r["id"],))


async def verify_backup(path):
    if not os.path.exists(path):
        return False, "missing"
    try:
        conn = sqlite3.connect(path)
        cur = conn.execute("PRAGMA integrity_check")
        res = cur.fetchone()
        conn.close()
        return bool(res and res[0] == "ok"), (res[0] if res else "unknown")
    except Exception as e:
        return False, str(e)


async def list_backups(limit=50):
    db = await get_db()
    rows = await db.fetchall(
        "SELECT * FROM backups ORDER BY id DESC LIMIT ?", (limit,),
    )
    for row in rows:
        row["file_available"] = bool(row.get("path") and os.path.isfile(row.get("path")))
    return rows


async def get_backup(backup_id):
    db = await get_db()
    row = await db.fetchone("SELECT * FROM backups WHERE id=?", (backup_id,))
    if row:
        row["file_available"] = bool(row.get("path") and os.path.isfile(row.get("path")))
    return row


async def verify_backup_record(backup_id):
    row = await get_backup(backup_id)
    if not row:
        return False, "Backup record not found."
    ok, detail = await verify_backup(row.get("path"))
    db = await get_db()
    await db.update("backups", {"verified": 1 if ok else 0}, "id=?", (backup_id,))
    return ok, detail


async def restore_backup(backup_id, actor_id, confirm=False):
    """Restore one verified backup after making a safety backup first.

    The caller must also pass server-side authorization and explicit
    confirmation.  Success is reported only after the restored file passes an
    integrity check.
    """
    if not confirm:
        return False, "Explicit confirmation is required."
    row = await get_backup(backup_id)
    if not row:
        return False, "Backup record not found."
    path = row.get("path")
    ok, detail = await verify_backup(path)
    if not ok:
        return False, "Backup verification failed: %s" % detail
    # Protect the current database state first.
    guard_ok, guard_name, guard_err = await create_backup()
    if not guard_ok:
        return False, "Could not create a safety backup before restore: %s" % guard_err
    try:
        source = sqlite3.connect(path)
        target = sqlite3.connect(Config.DATABASE_PATH)
        try:
            source.backup(target)
        finally:
            target.close()
            source.close()
        check_ok, check_detail = await verify_backup(Config.DATABASE_PATH)
        if not check_ok:
            raise RuntimeError("restored database failed integrity check: %s" % check_detail)
    except Exception as e:
        db = await get_db()
        try:
            await db.insert("recovery_events", {
                "backup_owner_id": actor_id, "timestamp": now_iso(),
                "success": 0, "notes": "restore failed: %s" % e,
            })
        except Exception:
            pass
        return False, "Restore failed: %s" % e
    db = await get_db()
    try:
        await db.insert("recovery_events", {
            "backup_owner_id": actor_id, "timestamp": now_iso(),
            "success": 1, "notes": "restored backup %s after safety backup %s" % (
                row.get("filename"), guard_name,
            ),
        })
    except Exception:
        pass
    from security.audit import log_audit
    await log_audit(actor_id, "backup_restored", "backup", backup_id,
                    "safety backup %s" % guard_name, severity="WARNING")
    return True, "Backup restored and verified. Safety backup: %s" % guard_name
