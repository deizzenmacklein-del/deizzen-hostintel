"""Make a consistent SQLite backup before running additive migrations.

Usage: python scripts/backup_before_migration.py [database_path] [backup_dir]
The copy is verified with PRAGMA integrity_check and never overwrites an
existing backup.  Rollback is a file copy from the backup over the live path.
"""
import os
import sqlite3
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def backup_database(db_path, backup_dir):
    db_path = os.path.abspath(db_path)
    if not os.path.exists(db_path):
        raise SystemExit("Database not found: %s" % db_path)
    os.makedirs(backup_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = os.path.join(backup_dir, os.path.basename(db_path) + ".pre-v3." + stamp + ".bak")
    if os.path.exists(target):
        raise SystemExit("Backup already exists: %s" % target)
    source = sqlite3.connect(db_path)
    dest = sqlite3.connect(target)
    try:
        source.backup(dest)
        check = dest.execute("PRAGMA integrity_check").fetchone()
        if not check or check[0] != "ok":
            raise SystemExit("Backup integrity check failed: %s" % (check,))
    finally:
        dest.close()
        source.close()
    return target


if __name__ == "__main__":
    db = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("DATABASE_PATH", os.path.join(ROOT, "data", "hostintel.db"))
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "backups")
    print(backup_database(db, out))
