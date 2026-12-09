"""Continuous monitoring and outage detection."""
import httpx
from config.settings import Config
from database.db import get_db, now_iso


async def check_host_availability(host):
    """Return (status_code_or_None, ok_bool)."""
    for scheme in ("https", "http"):
        try:
            async with httpx.AsyncClient(timeout=Config.CONN_TIMEOUT, follow_redirects=True, max_redirects=3, verify=False) as c:
                r = await c.get(f"{scheme}://{host}")
                if r.status_code < 500:
                    return r.status_code, True
        except Exception:
            continue
    return None, False


async def run_monitoring_cycle():
    db = await get_db()
    rows = await db.fetchall("SELECT * FROM monitoring_config WHERE enabled=1")
    for row in rows:
        host = row["host"]
        status_code, ok = await check_host_availability(host)
        now = now_iso()
        if ok:
            # recovery check
            if row.get("confirmed_down_at"):
                await db.update("monitoring_config", {
                    "last_check": now,
                    "last_status": "UP",
                    "confirmed_down_at": None,
                    "potential_down_since": None,
                    "recovered_at": now,
                }, "host=?", (host,))
                await db.insert("alerts", {
                    "alert_type": "RECOVERY",
                    "severity": "INFO",
                    "title": f"Host recovered: {host}",
                    "message": f"{host} is back online (HTTP {status_code})",
                    "target": host,
                    "created_at": now,
                })
            else:
                await db.update("monitoring_config", {
                    "last_check": now,
                    "last_status": "UP",
                    "potential_down_since": None,
                }, "host=?", (host,))
        else:
            # potentially down
            if not row.get("potential_down_since"):
                await db.update("monitoring_config", {
                    "last_check": now,
                    "last_status": "POTENTIALLY_DOWN",
                    "potential_down_since": now,
                }, "host=?", (host,))
            else:
                # confirm outage if down > 2 minutes
                import datetime
                try:
                    since = datetime.datetime.fromisoformat(row["potential_down_since"])
                    if (datetime.datetime.now(datetime.timezone.utc) - since).total_seconds() > 120:
                        if not row.get("confirmed_down_at"):
                            await db.update("monitoring_config", {
                                "last_check": now,
                                "last_status": "CONFIRMED_DOWN",
                                "confirmed_down_at": now,
                            }, "host=?", (host,))
                            await db.insert("alerts", {
                                "alert_type": "OUTAGE",
                                "severity": "HIGH",
                                "title": f"Host down: {host}",
                                "message": f"{host} confirmed down",
                                "target": host,
                                "created_at": now,
                            })
                except Exception:
                    pass
