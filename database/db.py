"""Database connection and helper utilities."""
import aiosqlite
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from config.settings import Config

DB_PATH = Config.DATABASE_PATH


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def gen_id(prefix=""):
    return f"{prefix}{uuid.uuid4().hex[:12]}"


class Database:
    def __init__(self, path=None):
        self.path = path or DB_PATH
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)

    async def connect(self):
        self.conn = await aiosqlite.connect(self.path)
        self.conn.row_factory = aiosqlite.Row
        await self.conn.execute("PRAGMA foreign_keys = ON")
        return self

    async def init_schema(self):
        from database.schema import SCHEMA_SQL
        await self.conn.executescript(SCHEMA_SQL)
        # lightweight migrations
        for stmt in (
            "ALTER TABLE scan_jobs ADD COLUMN result_json TEXT",
            "ALTER TABLE scan_jobs ADD COLUMN cancel_flag INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE scan_jobs ADD COLUMN cancelled_at TEXT",
            "ALTER TABLE scan_jobs ADD COLUMN cancelled_by INTEGER",
            "ALTER TABLE scan_jobs ADD COLUMN cancel_reason TEXT",
            "ALTER TABLE registry_entries ADD COLUMN submitted_by INTEGER",
            "ALTER TABLE registry_entries ADD COLUMN submitted_username TEXT",
            "ALTER TABLE registry_entries ADD COLUMN submission_source TEXT",
            "ALTER TABLE registry_entries ADD COLUMN submitted_at TEXT",
            "ALTER TABLE admin_messages ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE admin_messages ADD COLUMN document_file_id TEXT",
            "ALTER TABLE administrators ADD COLUMN role TEXT",
            "ALTER TABLE registry_entries ADD COLUMN source_ref TEXT",
            "ALTER TABLE registry_entries ADD COLUMN target_type TEXT",
            "ALTER TABLE registry_entries ADD COLUMN origin TEXT",
            "ALTER TABLE registry_entries ADD COLUMN verification_status TEXT DEFAULT 'UNVERIFIED'",
            "ALTER TABLE registry_entries ADD COLUMN updated_at TEXT",
            "ALTER TABLE notifications ADD COLUMN ref_type TEXT",
            "ALTER TABLE notifications ADD COLUMN ref_id TEXT",
            "ALTER TABLE admin_messages ADD COLUMN broadcast_id TEXT",
            "ALTER TABLE admin_messages ADD COLUMN message_type TEXT DEFAULT 'TEXT'",
            "ALTER TABLE admin_messages ADD COLUMN subject TEXT",
            "ALTER TABLE backups ADD COLUMN backup_type TEXT DEFAULT 'MANUAL'",
            "ALTER TABLE backups ADD COLUMN status TEXT DEFAULT 'COMPLETED'",
            "ALTER TABLE backups ADD COLUMN reference TEXT",
            "ALTER TABLE provider_config ADD COLUMN last_success TEXT",
            "ALTER TABLE provider_config ADD COLUMN last_failure TEXT",
            "ALTER TABLE provider_config ADD COLUMN last_error TEXT",
            "ALTER TABLE provider_config ADD COLUMN last_latency_ms INTEGER",
            "ALTER TABLE audit_logs ADD COLUMN previous_value TEXT",
            "ALTER TABLE audit_logs ADD COLUMN new_value TEXT",
            "ALTER TABLE audit_logs ADD COLUMN result TEXT",
            "ALTER TABLE invoices ADD COLUMN payment_instructions TEXT",
            "ALTER TABLE users ADD COLUMN suspended_until TEXT",
        ):
            try:
                await self.conn.execute(stmt)
            except Exception:
                pass
        # Record the additive Phase 1 schema version once.
        try:
            cur = await self.conn.execute("SELECT COUNT(*) FROM schema_migrations WHERE version=1")
            row = await cur.fetchone()
            if not row or not row[0]:
                await self.conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?,?,?)",
                    (1, "phase1_complete_system_schema", now_iso()),
                )
        except Exception:
            pass
        await self.conn.commit()

    async def close(self):
        if self.conn:
            await self.conn.close()

    # Generic helpers
    async def execute(self, sql, params=()):
        cur = await self.conn.execute(sql, params)
        await self.conn.commit()
        return cur

    async def fetchone(self, sql, params=()):
        cur = await self.conn.execute(sql, params)
        row = await cur.fetchone()
        return dict(row) if row else None

    async def fetchall(self, sql, params=()):
        cur = await self.conn.execute(sql, params)
        rows = await cur.fetchall()
        return [dict(r) for r in rows]

    async def insert(self, table, data):
        cols = ", ".join(data.keys())
        placeholders = ", ".join("?" for _ in data)
        sql = f"INSERT INTO {table} ({cols}) VALUES ({placeholders})"
        cur = await self.conn.execute(sql, tuple(data.values()))
        await self.conn.commit()
        return cur.lastrowid

    async def update(self, table, data, where, params=()):
        sets = ", ".join(f"{k}=?" for k in data.keys())
        sql = f"UPDATE {table} SET {sets} WHERE {where}"
        cur = await self.conn.execute(sql, tuple(data.values()) + tuple(params))
        await self.conn.commit()
        return cur.rowcount

    async def delete(self, table, where, params=()):
        sql = f"DELETE FROM {table} WHERE {where}"
        cur = await self.conn.execute(sql, params)
        await self.conn.commit()
        return cur.rowcount


_db_instance = None


async def get_db():
    global _db_instance
    if _db_instance is None:
        _db_instance = Database()
        await _db_instance.connect()
        await _db_instance.init_schema()
    return _db_instance
