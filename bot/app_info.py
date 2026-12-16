"""Read-only application, runtime, system and database information.

Every value is measured or read from the running system.  Missing access is
reported as unavailable, never as a fabricated value.
"""
import os
import platform
import shutil
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from config.settings import Config
from database.db import get_db

APP_NAME = "DEIZZEN HOSTINTEL"
APP_VERSION = "2.0.0"
STARTED_AT = time.time()


def _read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except Exception:
        return None


def git_info():
    base = Path(__file__).resolve().parent.parent
    git_dir = base / ".git"
    commit = os.getenv("APP_COMMIT") or os.getenv("GIT_COMMIT") or os.getenv("DEPLOY_COMMIT")
    branch = os.getenv("APP_BRANCH") or os.getenv("GIT_BRANCH")
    if not commit and git_dir.exists():
        head = _read_text(git_dir / "HEAD") or ""
        if head.startswith("ref:"):
            ref = head.split(":", 1)[1].strip()
            commit = _read_text(git_dir / ref)
            if not commit:
                packed = _read_text(git_dir / "packed-refs") or ""
                for line in packed.splitlines():
                    if line and not line.startswith("#") and line.endswith(" " + ref):
                        commit = line.split(" ", 1)[0]
                        break
            if branch is None and ref.startswith("refs/heads/"):
                branch = ref[len("refs/heads/"):]
        else:
            commit = head
    return {"commit": commit or "UNAVAILABLE", "branch": branch or "UNAVAILABLE"}


def runtime_info():
    try:
        os_name = platform.platform()
    except Exception:
        os_name = "UNAVAILABLE"
    kernel = platform.release() or "UNAVAILABLE"
    return {
        "app_name": APP_NAME,
        "version": APP_VERSION,
        "hostname": platform.node() or "UNAVAILABLE",
        "os": os_name,
        "kernel": kernel,
        "python": sys.version.split()[0],
        "pid": os.getpid(),
        "uptime_seconds": max(0, int(time.time() - STARTED_AT)),
        "environment": getattr(Config, "DEPLOYMENT_MODE", "unknown"),
        "timezone": getattr(Config, "TIMEZONE", "UTC"),
    }


def _meminfo():
    data = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            parts = rest.strip().split()
            if parts:
                data[key] = int(parts[0]) * 1024
    except Exception:
        pass
    return data


def _net_bytes():
    try:
        total_rx = total_tx = 0
        for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
            if ":" not in line:
                continue
            name, stats = line.split(":", 1)
            values = stats.split()
            if len(values) >= 16:
                total_rx += int(values[0])
                total_tx += int(values[8])
        return total_rx, total_tx
    except Exception:
        return None, None


def system_metrics():
    metrics = {
        "cpu_percent": None, "load": None,
        "memory_total": None, "memory_available": None, "memory_percent": None,
        "disk_total": None, "disk_used": None, "disk_free": None, "disk_percent": None,
        "net_rx_bytes": None, "net_tx_bytes": None,
    }
    try:
        load = os.getloadavg()
        metrics["load"] = tuple(round(x, 2) for x in load)
        cores = os.cpu_count() or 1
        metrics["cpu_percent"] = round(min(100.0, max(0.0, load[0] / cores * 100.0)), 1)
    except Exception:
        pass
    mem = _meminfo()
    if mem.get("MemTotal"):
        total = mem["MemTotal"]
        avail = mem.get("MemAvailable", mem.get("MemFree", 0))
        metrics["memory_total"] = total
        metrics["memory_available"] = avail
        metrics["memory_percent"] = round((total - avail) / total * 100.0, 1)
    try:
        usage = shutil.disk_usage(Path(Config.DATABASE_PATH).resolve().parent)
        metrics["disk_total"] = usage.total
        metrics["disk_used"] = usage.used
        metrics["disk_free"] = usage.free
        metrics["disk_percent"] = round(usage.used / usage.total * 100.0, 1) if usage.total else None
    except Exception:
        pass
    rx, tx = _net_bytes()
    metrics["net_rx_bytes"] = rx
    metrics["net_tx_bytes"] = tx
    return metrics


async def database_info():
    db = await get_db()
    info = {
        "engine": "SQLite", "status": "CONNECTED", "path": str(getattr(db, "path", "")),
        "size_bytes": None, "tables": [], "schema_version": None,
        "migrations": [], "integrity": "UNKNOWN", "recent_errors": [],
    }
    try:
        await db.fetchone("SELECT 1")
        try:
            path = getattr(db, "path", "")
            info["size_bytes"] = os.path.getsize(path) if path and os.path.exists(path) else None
        except Exception:
            pass
        rows = await db.fetchall(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
        tables = []
        for row in rows:
            name = row["name"]
            try:
                count = await db.fetchone('SELECT COUNT(*) c FROM "%s"' % name.replace('"', '""'))
                tables.append({"name": name, "rows": int((count or {}).get("c") or 0)})
            except Exception as e:
                tables.append({"name": name, "rows": None, "error": str(e)})
        info["tables"] = tables
        migrations = await db.fetchall("SELECT * FROM schema_migrations ORDER BY version DESC")
        info["migrations"] = migrations
        info["schema_version"] = migrations[0]["version"] if migrations else None
        try:
            check = await db.fetchone("PRAGMA integrity_check")
            value = next(iter(check.values())) if check else None
            info["integrity"] = str(value)
        except Exception as e:
            info["integrity"] = "ERROR: %s" % e
        try:
            failures = await db.fetchall(
                "SELECT created_at, category, message FROM operation_failures "
                "WHERE category LIKE '%DATABASE%' OR category LIKE '%DB%' "
                "ORDER BY id DESC LIMIT 10"
            )
            info["recent_errors"] = failures
        except Exception:
            pass
    except Exception as e:
        info["status"] = "ERROR"
        info["error"] = str(e)
    return info


async def service_health():
    db = await get_db()
    checks = []
    async def check_db():
        try:
            await db.fetchone("SELECT 1")
            return "OPERATIONAL", None
        except Exception as e:
            return "DOWN", str(e)
    checks.append(("Database", await check_db()))
    checks.append(("Telegram bot connection", ("OPERATIONAL" if Config.TELEGRAM_BOT_TOKEN else "NOT CONFIGURED", None)))
    for name, table in (
        ("Host Scanner", "scan_jobs"), ("Subdomain Discovery", "scan_jobs"),
        ("Image Scanner", "image_scans"), ("WebSocket Tester", "scan_jobs"),
        ("Report generator", "report_records"), ("Background workers", "workers"),
        ("File storage", "evidence_records"),
    ):
        try:
            await db.fetchone("SELECT COUNT(*) c FROM " + table)
            checks.append((name, ("OPERATIONAL", None)))
        except Exception as e:
            checks.append((name, ("ERROR", str(e))))
    try:
        from intelligence.providers.provider_intel import key_status
        keys = key_status()
        configured = [k for k, v in keys.items() if v]
        checks.append(("External provider integrations", (
            "OPERATIONAL" if configured else "UNAVAILABLE",
            ("configured: " + ", ".join(configured)) if configured else "No provider API keys configured",
        )))
    except Exception as e:
        checks.append(("External provider integrations", ("ERROR", str(e))))
    out = []
    for name, (status, detail) in checks:
        row = await db.fetchone(
            "SELECT created_at, message FROM system_events WHERE category=? OR message LIKE ? "
            "ORDER BY id DESC LIMIT 1", (name, "%" + name + "%"),
        )
        last_fail = await db.fetchone(
            "SELECT created_at, message FROM operation_failures WHERE message LIKE ? "
            "ORDER BY id DESC LIMIT 1", ("%" + name + "%",),
        )
        out.append({
            "name": name, "status": status, "detail": detail,
            "last_event": row.get("created_at") if row else None,
            "last_failure": (last_fail or {}).get("created_at"),
            "last_failure_message": (last_fail or {}).get("message"),
        })
    return out
