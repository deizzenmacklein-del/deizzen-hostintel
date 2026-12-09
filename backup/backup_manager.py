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
