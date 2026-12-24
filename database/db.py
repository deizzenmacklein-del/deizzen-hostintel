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
            ("notifications", "dismissed_at", "TEXT"),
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
        # Merge case-duplicate registry hosts safely.  The canonical row keeps
        # the earliest registry number; missing fields are filled from the
        # duplicates, every history row and scan link is moved to the
        # canonical registry number, and an auditable MERGED history entry is
        # written before the duplicate entry row is removed.
        try:
            await self._merge_registry_case_duplicates()
        except Exception as exc:
            logger.error("Registry duplicate merge failed: %s", exc)
            raise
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
            (4, "menu_v3_screen_state"),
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

    async def _merge_registry_case_duplicates(self):
        """Merge registry_entries rows whose hosts differ only by case/space.

        Safe and idempotent: runs inside ``init_schema`` after additive
        migrations.  All history and scan links are retained under the
        canonical row.  See ``registry.audit_registry_consistency``.
        """
        cur = await self.conn.execute("SELECT * FROM registry_entries")
        entries = [dict(row) for row in await cur.fetchall()]
        if not entries:
            return 0
        cur = await self.conn.execute("PRAGMA table_info(registry_entries)")
        columns = [row[1] for row in await cur.fetchall()]
        grouped = {}
        for entry in entries:
            key = str(entry.get("host") or "").strip().lower()
            if not key:
                continue
            grouped.setdefault(key, []).append(entry)
        merged_count = 0
        for key, group in sorted(grouped.items()):
            if len(group) < 2:
                continue
            group.sort(key=lambda row: (
                row.get("registry_number") if row.get("registry_number") is not None else 0,
                row.get("id") if row.get("id") is not None else 0,
            ))
            primary = group[0]
            primary_number = primary.get("registry_number")
            now = now_iso()
            # Preserve every original host spelling as a source alias.
            for entry in group:
                old_host = entry.get("host")
                if old_host and old_host != key:
                    try:
                        await self.conn.execute(
                            "INSERT OR IGNORE INTO source_aliases "
                            "(alias, registry_number, created_at) VALUES (?,?,?)",
                            (old_host, primary_number, now),
                        )
                    except Exception:
                        pass
            updates = {}
            changes = []
            for column in columns:
                if column in ("id", "registry_number", "host"):
                    continue
                old_value = primary.get(column)
                if column == "first_discovered":
                    values = [row.get(column) for row in group if row.get(column)]
                    new_value = min(values) if values else old_value
                elif column in ("last_verified", "last_scan_at", "updated_at"):
                    values = [row.get(column) for row in group if row.get(column)]
                    new_value = max(values) if values else old_value
                elif column == "subdomain_count":
                    values = []
                    for row in group:
                        try:
                            if row.get(column) is not None:
                                values.append(int(row.get(column)))
                        except (TypeError, ValueError):
                            pass
                    new_value = max(values) if values else old_value
                elif old_value in (None, ""):
                    new_value = next(
                        (row.get(column) for row in group[1:]
                         if row.get(column) not in (None, "")),
                        old_value,
                    )
                else:
                    continue
                if new_value != old_value:
                    updates[column] = new_value
                    changes.append((column, old_value, new_value))
            if updates:
                assignments = ", ".join("%s=?" % column for column in updates)
                await self.conn.execute(
                    "UPDATE registry_entries SET %s WHERE registry_number=?" % assignments,
                    (*updates.values(), primary_number),
                )
                for column, old_value, new_value in changes:
                    await self.conn.execute(
                        "INSERT INTO registry_history "
                        "(registry_number, change_type, field_name, old_value, "
                        "new_value, changed_at) VALUES (?,?,?,?,?,?)",
                        (primary_number, "MERGED", column,
                         None if old_value is None else str(old_value),
                         None if new_value is None else str(new_value), now),
                    )
            for duplicate in group[1:]:
                dup_number = duplicate.get("registry_number")
                dup_host = duplicate.get("host")
                if dup_number is None or dup_number == primary_number:
                    continue
                # Preserve the old host spelling as a source alias when the
                # alias table exists.
                try:
                    await self.conn.execute(
                        "INSERT OR IGNORE INTO source_aliases "
                        "(alias, registry_number, created_at) VALUES (?,?,?)",
                        (dup_host, primary_number, now),
                    )
                except Exception:
                    pass
                # Move any table references to the canonical registry number.
                try:
                    cur = await self.conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                    tables = [row[0] for row in await cur.fetchall()]
                except Exception:
                    tables = []
                for table in tables:
                    if table in (
                        "registry_entries", "registry_history",
                        "registry_scan_links", "sqlite_sequence",
                    ) or table.startswith("sqlite_"):
                        continue
                    try:
                        cur = await self.conn.execute("PRAGMA table_info(%s)" % table)
                        table_columns = {row[1] for row in await cur.fetchall()}
                        if "registry_number" in table_columns:
                            await self.conn.execute(
                                "UPDATE %s SET registry_number=? WHERE registry_number=?" % table,
                                (primary_number, dup_number),
                            )
                    except Exception:
                        continue
                # Move scan links, avoiding duplicate (registry_number, scan_job_id).
                try:
                    await self.conn.execute(
                        "INSERT OR IGNORE INTO registry_scan_links "
                        "(registry_number, scan_job_id, scan_type, target, created_at) "
                        "SELECT ?, scan_job_id, scan_type, target, created_at "
                        "FROM registry_scan_links WHERE registry_number=?",
                        (primary_number, dup_number),
                    )
                    await self.conn.execute(
                        "DELETE FROM registry_scan_links WHERE registry_number=?",
                        (dup_number,),
                    )
                except Exception:
                    pass
                # Move every history row to the canonical row, then record the
                # merge itself so the old registry number stays traceable.
                await self.conn.execute(
                    "UPDATE registry_history SET registry_number=? "
                    "WHERE registry_number=?",
                    (primary_number, dup_number),
                )
                for field, old_value, new_value in (
                    ("registry_number", dup_number, primary_number),
                    ("host", dup_host, key),
                ):
                    await self.conn.execute(
                        "INSERT INTO registry_history "
                        "(registry_number, change_type, field_name, old_value, "
                        "new_value, changed_at) VALUES (?,?,?,?,?,?)",
                        (primary_number, "MERGED", field,
                         None if old_value is None else str(old_value),
                         None if new_value is None else str(new_value), now),
                    )
                await self.conn.execute(
                    "DELETE FROM registry_entries WHERE registry_number=?",
                    (dup_number,),
                )
                merged_count += 1
            # Normalise the canonical host only after duplicate rows are gone,
            # because the legacy unique host index is case-sensitive.
            old_primary_host = primary.get("host")
            if old_primary_host != key:
                await self.conn.execute(
                    "UPDATE registry_entries SET host=? WHERE registry_number=?",
                    (key, primary_number),
                )
                await self.conn.execute(
                    "INSERT INTO registry_history "
                    "(registry_number, change_type, field_name, old_value, "
                    "new_value, changed_at) VALUES (?,?,?,?,?,?)",
                    (primary_number, "MERGED", "host",
                     None if old_primary_host is None else str(old_primary_host),
                     key, now),
                )
        return merged_count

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
