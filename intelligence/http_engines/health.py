"""Engine health: what is installed, what actually runs, and when it was seen.

The difference matters.  A path in ``requirements.txt`` or an entry on ``PATH``
is not an operational engine.  This module only reports ``operational`` after
the adapter's own version probe succeeded, and it records each check so the
Engines screen can show the last success and the last failure.
"""
from __future__ import annotations

from intelligence.http_engines import capabilities
from intelligence.http_engines.evidence import (
    ENGINE_ASYNC, ENGINE_CURL, ENGINE_HTTPIE, ENGINE_OHA, ENGINE_PD_HTTPX,
    ENGINE_REQWEST, ENGINE_WGET2, now_iso,
)

ORDER = (
    ENGINE_CURL, ENGINE_PD_HTTPX, ENGINE_HTTPIE, ENGINE_WGET2,
    ENGINE_REQWEST, ENGINE_OHA, ENGINE_ASYNC,
)

ROLE_ORDER = {
    ENGINE_CURL: 1,
    ENGINE_PD_HTTPX: 2,
    ENGINE_HTTPIE: 3,
    ENGINE_WGET2: 4,
    ENGINE_REQWEST: 5,
    ENGINE_OHA: 6,
    ENGINE_ASYNC: 7,
}


def current_health():
    """A snapshot for display.  No network request is made."""
    data = capabilities.get_engine_capabilities()
    engines = []
    for name in ORDER:
        item = dict(data["engines"].get(name) or {})
        installed = bool(item.get("available"))
        operational = installed and (
            item.get("version") is not None or name == ENGINE_ASYNC
        )
        engines.append({
            "engine": name,
            "version": item.get("version"),
            "installed": installed,
            "operational": operational,
            "path": item.get("path"),
            "role": item.get("role"),
            "priority": item.get("priority") or ROLE_ORDER.get(name),
            "pinned": item.get("pinned"),
            "pin_method": item.get("pin_method"),
            "capabilities": item.get("roles") or [],
            "detail": None if installed else "not installed or version probe failed",
        })
    return {
        "checked_at": now_iso(),
        "engines": engines,
        "selection": data.get("selection") or {},
    }


async def record_health(db=None, snapshot=None):
    """Persist one health snapshot.  A storage failure never breaks a command."""
    snapshot = snapshot or current_health()
    if db is None:
        try:
            from database.db import get_db
            db = await get_db()
        except Exception:
            return False
    rows = [(
        item["engine"], item.get("version"), 1 if item.get("installed") else 0,
        1 if item.get("operational") else 0, item.get("detail"),
        snapshot.get("checked_at") or now_iso(),
    ) for item in snapshot.get("engines") or ()]
    if not rows:
        return False
    try:
        await db.conn.executemany(
            "INSERT INTO http_engine_health "
            "(engine, engine_version, installed, operational, detail, checked_at) "
            "VALUES (?,?,?,?,?,?)",
            rows,
        )
        await db.conn.commit()
        return True
    except Exception:
        return False


async def latest_health(db=None):
    """The newest health row per engine, newest first."""
    if db is None:
        try:
            from database.db import get_db
            db = await get_db()
        except Exception:
            return {}
    try:
        rows = await db.fetchall(
            "SELECT engine, engine_version, installed, operational, detail, checked_at "
            "FROM http_engine_health WHERE id IN ("
            "  SELECT MAX(id) FROM http_engine_health GROUP BY engine"
            ")",
        )
    except Exception:
        return {}
    return {row["engine"]: row for row in rows}


def merge_health(snapshot, history):
    """Add the last persisted check to a live snapshot without inventing one."""
    snapshot = dict(snapshot or {})
    history = history or {}
    engines = []
    for item in snapshot.get("engines") or ():
        row = history.get(item.get("engine")) or {}
        item = dict(item)
        if row:
            item["last_checked_at"] = row.get("checked_at")
            item["last_operational"] = bool(row.get("operational"))
            item["last_version"] = row.get("engine_version")
        engines.append(item)
    snapshot["engines"] = engines
    return snapshot
