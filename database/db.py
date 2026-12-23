"""Database connection and helper utilities."""
import aiosqlite
import logging
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from config.settings import Config

DB_PATH = Config.DATABASE_PATH
logger = logging.getLogger(__name__)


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
        # Additive, repeatable migrations.  A real migration failure is never
        # hidden: an existing column is expected, every other error is raised
        # after an actionable log line.
        migrations = (
            ("scan_jobs", "result_json", "TEXT"),
            ("scan_jobs", "cancel_flag", "INTEGER NOT NULL DEFAULT 0"),
            ("scan_jobs", "cancelled_at", "TEXT"),
            ("scan_jobs", "cancelled_by", "INTEGER"),
            ("scan_jobs", "cancel_reason", "TEXT"),
            ("scan_jobs", "worker_id", "TEXT"),
            ("scan_jobs", "retry_of", "TEXT"),
            ("scan_jobs", "retry_count", "INTEGER NOT NULL DEFAULT 0"),
            ("registry_entries", "resolved_ip", "TEXT"),
            ("registry_entries", "http_status", "INTEGER"),
            ("registry_entries", "server_tech", "TEXT"),
            ("registry_entries", "os_indicator", "TEXT"),
            ("registry_entries", "cdn_proxy", "TEXT"),
            ("registry_entries", "working_subdomains", "TEXT"),
            ("registry_entries", "discovery_source", "TEXT"),
            ("registry_entries", "last_verified", "TEXT"),
            ("registry_entries", "monitoring_enabled", "INTEGER DEFAULT 0"),
            ("registry_entries", "monitoring_interval", "INTEGER"),
            ("registry_entries", "status", "TEXT DEFAULT 'ACTIVE'"),
            ("registry_entries", "confidence", "TEXT DEFAULT 'UNKNOWN'"),
            ("registry_entries", "submitted_by", "INTEGER"),
            ("registry_entries", "submitted_username", "TEXT"),
            ("registry_entries", "submission_source", "TEXT"),
            ("registry_entries", "submitted_at", "TEXT"),
            ("admin_messages", "attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("admin_messages", "document_file_id", "TEXT"),
            ("admin_messages", "report_id", "TEXT"),
            ("admin_message_batches", "report_id", "TEXT"),
            ("admin_message_batches", "report_reference", "TEXT"),
            ("admin_message_batches", "idempotency_key", "TEXT"),
            ("administrators", "role", "TEXT"),
            ("registry_entries", "source_ref", "TEXT"),
            ("registry_entries", "target_type", "TEXT"),
            ("registry_entries", "origin", "TEXT"),
            ("registry_entries", "verification_status", "TEXT DEFAULT 'UNVERIFIED'"),
            ("registry_entries", "updated_at", "TEXT"),
            ("notifications", "ref_type", "TEXT"),
            ("notifications", "ref_id", "TEXT"),
            ("admin_messages", "broadcast_id", "TEXT"),
            ("admin_messages", "message_type", "TEXT DEFAULT 'TEXT'"),
            ("admin_messages", "subject", "TEXT"),
            ("backups", "backup_type", "TEXT DEFAULT 'MANUAL'"),
            ("backups", "status", "TEXT DEFAULT 'COMPLETED'"),
            ("backups", "reference", "TEXT"),
            ("provider_config", "last_success", "TEXT"),
            ("provider_config", "last_failure", "TEXT"),
            ("provider_config", "last_error", "TEXT"),
            ("provider_config", "last_latency_ms", "INTEGER"),
            ("audit_logs", "previous_value", "TEXT"),
            ("audit_logs", "new_value", "TEXT"),
            ("audit_logs", "result", "TEXT"),
            ("invoices", "payment_instructions", "TEXT"),
            ("users", "suspended_until", "TEXT"),
            ("report_records", "storage_path", "TEXT"),
            ("report_records", "config_json", "TEXT"),
            ("scheduled_reports", "report_type", "TEXT NOT NULL DEFAULT 'CONSOLIDATED'"),
            ("scheduled_reports", "format", "TEXT NOT NULL DEFAULT 'pdf'"),
            ("scheduled_reports", "template_id", "TEXT DEFAULT 'default'"),
            ("scheduled_reports", "timezone", "TEXT NOT NULL DEFAULT 'UTC'"),
            ("scheduled_reports", "time_of_day", "TEXT NOT NULL DEFAULT '09:00'"),
            ("scheduled_reports", "day_of_week", "INTEGER NOT NULL DEFAULT 1"),
            ("scheduled_reports", "day_of_month", "INTEGER NOT NULL DEFAULT 1"),
            ("scheduled_reports", "config_json", "TEXT"),
            ("scheduled_reports", "last_error", "TEXT"),
            ("scheduled_reports", "last_execution_ref", "TEXT"),
            ("scheduled_reports", "last_report_id", "TEXT"),
            ("scheduled_reports", "attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("scheduled_reports", "max_attempts", "INTEGER NOT NULL DEFAULT 3"),
            ("scheduled_reports", "retry_at", "TEXT"),
            ("scheduled_reports", "claim_token", "TEXT"),
            ("scheduled_reports", "claimed_at", "TEXT"),
            ("scheduled_reports", "lock_expires_at", "TEXT"),
            ("notification_outbox", "telegram_message_id", "INTEGER"),
            ("registry_entries", "last_scan_id", "TEXT"),
            ("registry_entries", "last_scan_type", "TEXT"),
            ("registry_entries", "last_scan_at", "TEXT"),
            ("registry_entries", "classification", "TEXT"),
            ("registry_entries", "https_status", "INTEGER"),
            ("registry_entries", "subdomain_count", "INTEGER DEFAULT 0"),
        )
        for table, column, ddl in migrations:
            await self._ensure_column(table, column, ddl)
        # Indexes on migrated columns are created after the additive ALTERs so
        # an old schema copy upgrades cleanly.
        # Idempotent additive backfill: normalise unique host case variants and
        # link existing last_scan_id rows.  Nothing is dropped or overwritten;
        # case duplicates are reported by registry.audit_registry_consistency.
        try:
            await self.conn.execute(
                "UPDATE registry_entries SET host=lower(trim(host)) "
                "WHERE host != lower(trim(host)) AND NOT EXISTS ("
                "SELECT 1 FROM registry_entries other WHERE other.id != registry_entries.id "
                "AND lower(trim(other.host)) = lower(trim(registry_entries.host)))"
            )
            await self.conn.execute(
                "INSERT OR IGNORE INTO registry_scan_links "
                "(registry_number, scan_job_id, scan_type, target, created_at) "
                "SELECT registry_number, last_scan_id, last_scan_type, lower(host), "
                "coalesce(last_scan_at, first_discovered) FROM registry_entries "
                "WHERE last_scan_id IS NOT NULL AND last_scan_id != ''"
            )
        except Exception as exc:
            logger.warning("Registry backfill skipped: %s", exc)
        for index_sql in (
            "CREATE INDEX IF NOT EXISTS idx_registry_status ON registry_entries(status)",
            "CREATE INDEX IF NOT EXISTS idx_registry_updated ON registry_entries(updated_at)",
            "CREATE INDEX IF NOT EXISTS idx_registry_ip ON registry_entries(resolved_ip)",
            "CREATE INDEX IF NOT EXISTS idx_registry_history_number ON registry_history(registry_number, id)",
            "CREATE INDEX IF NOT EXISTS idx_scan_jobs_user_created ON scan_jobs(user_telegram_id, created_at)",
            "CREATE INDEX IF NOT EXISTS idx_scan_jobs_target ON scan_jobs(target)",
            "CREATE INDEX IF NOT EXISTS idx_host_scan_results_job ON host_scan_results(job_id)",
            "CREATE INDEX IF NOT EXISTS idx_discovered_hosts_session ON discovered_hosts(session_id)",
            "CREATE INDEX IF NOT EXISTS idx_discovered_hosts_host ON discovered_hosts(host)",
            "CREATE INDEX IF NOT EXISTS idx_sni_results_job ON sni_results(job_id)",
            "CREATE INDEX IF NOT EXISTS idx_websocket_results_job ON websocket_results(job_id)",
            "CREATE INDEX IF NOT EXISTS idx_registry_last_scan ON registry_entries(last_scan_id)",
        ):
            await self.conn.execute(index_sql)
        await self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_message_batches_idem "
            "ON admin_message_batches(idempotency_key)"
        )
        # Record additive schema versions once.
        for version, name in (
            (1, "phase1_complete_system_schema"),
            (2, "phase1_completion_hardening"),
            (3, "registry_links_indexes_and_scan_columns"),
        ):
            cur = await self.conn.execute(
                "SELECT COUNT(*) FROM schema_migrations WHERE version=?", (version,),
            )
            row = await cur.fetchone()
            if not row or not row[0]:
                await self.conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?,?,?)",
                    (version, name, now_iso()),
                )
        await self.conn.commit()

    async def _ensure_column(self, table, column, ddl):
        cur = await self.conn.execute("PRAGMA table_info(%s)" % table)
        columns = {row[1] for row in await cur.fetchall()}
        if column in columns:
            return
        try:
            await self.conn.execute(
                "ALTER TABLE %s ADD COLUMN %s %s" % (table, column, ddl)
            )
        except sqlite3.OperationalError as exc:
            if "duplicate column name" in str(exc).lower():
                return
            logger.error("Migration failed for %s.%s: %s", table, column, exc)
            raise
        except Exception:
            logger.exception("Migration failed for %s.%s", table, column)
            raise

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
