"""Continuous monitoring and outage detection."""
from config.settings import Config
from database.db import get_db, now_iso
from security.ssrf import pinned_fetch


async def check_host_availability(host):
    """Return (status_code_or_None, ok_bool) using the pinned transport."""
    for scheme in ("https", "http"):
        try:
            r, _, err = await pinned_fetch(
                f"{scheme}://{host}",
                timeout=Config.CONN_TIMEOUT,
                max_redirects=3,
            )
            if r is not None and not err and r.status_code < 500:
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
                try:
                    from notifications.notification_queue import enqueue_notification
                    from config.settings import Config
                    await enqueue_notification(Config.PRIMARY_OWNER_ID, "RECOVERY", {"target": host, "text": f"Host recovered: {host} (HTTP {status_code})"})
                except Exception:
                    pass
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
                            try:
                                from notifications.notification_queue import enqueue_notification
                                from config.settings import Config
                                await enqueue_notification(Config.PRIMARY_OWNER_ID, "OUTAGE", {"target": host, "text": f"Host down: {host} confirmed down"})
                            except Exception:
                                pass
                except Exception:
                    pass
