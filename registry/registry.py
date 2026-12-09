"""Automatic host intelligence registry."""
from database.db import get_db, now_iso


async def next_registry_number():
    db = await get_db()
    row = await db.fetchone("SELECT MAX(registry_number) as m FROM registry_entries")
    m = row["m"] if row and row["m"] is not None else 0
    return m + 1


async def add_or_update_host(host, data):
    db = await get_db()
    existing = await db.fetchone("SELECT * FROM registry_entries WHERE host=?", (host,))
    if existing:
        # update
        update_data = {
            "resolved_ip": data.get("resolved_ip", existing["resolved_ip"]),
            "http_status": data.get("http_status", existing["http_status"]),
            "server_tech": data.get("server_tech", existing["server_tech"]),
            "os_indicator": data.get("os_indicator", existing["os_indicator"]),
            "cdn_proxy": data.get("cdn_proxy", existing["cdn_proxy"]),
            "last_verified": now_iso(),
        }
        if data.get("working_subdomains"):
            update_data["working_subdomains"] = data["working_subdomains"]
        await db.update("registry_entries", update_data, "host=?", (host,))
        # record history
        await db.insert("registry_history", {
            "registry_number": existing["registry_number"],
            "change_type": "UPDATED",
            "field_name": "reverified",
            "old_value": None,
            "new_value": now_iso(),
            "changed_at": now_iso(),
        })
        return existing["registry_number"], False
    # new entry
    num = await next_registry_number()
    await db.insert("registry_entries", {
        "registry_number": num,
        "host": host,
        "resolved_ip": data.get("resolved_ip"),
        "http_status": data.get("http_status"),
        "server_tech": data.get("server_tech"),
        "os_indicator": data.get("os_indicator"),
        "cdn_proxy": data.get("cdn_proxy"),
        "working_subdomains": data.get("working_subdomains"),
        "discovery_source": data.get("discovery_source"),
        "first_discovered": now_iso(),
        "last_verified": now_iso(),
        "monitoring_enabled": 0,
        "status": "ACTIVE",
        "confidence": data.get("confidence", "UNKNOWN"),
    })
    await db.insert("registry_history", {
        "registry_number": num,
        "change_type": "CREATED",
        "field_name": "host",
        "old_value": None,
        "new_value": host,
        "changed_at": now_iso(),
    })
    return num, True


async def get_registry_page(page=1, per_page=10, filter_status=None):
    db = await get_db()
    offset = (page - 1) * per_page
    q = "SELECT * FROM registry_entries"
    params = []
    if filter_status:
        q += " WHERE status=?"
        params.append(filter_status)
    q += " ORDER BY registry_number ASC LIMIT ? OFFSET ?"
    params += [per_page, offset]
    rows = await db.fetchall(q, tuple(params))
    total_row = await db.fetchone("SELECT COUNT(*) as c FROM registry_entries" + (" WHERE status=?" if filter_status else ""), tuple([filter_status] if filter_status else ()))
    total = total_row["c"] if total_row else 0
    return rows, total


async def search_registry(query):
    db = await get_db()
    q = "SELECT * FROM registry_entries WHERE host LIKE ? OR resolved_ip LIKE ? ORDER BY registry_number ASC"
    like = f"%{query}%"
    return await db.fetchall(q, (like, like))


async def get_registry_entry(registry_number=None, host=None):
    db = await get_db()
    if registry_number is not None:
        return await db.fetchone("SELECT * FROM registry_entries WHERE registry_number=?", (registry_number,))
    if host:
        return await db.fetchone("SELECT * FROM registry_entries WHERE host=?", (host,))
    return None


async def toggle_monitoring(host, enabled, interval=None):
    db = await get_db()
    data = {"monitoring_enabled": 1 if enabled else 0}
    if interval is not None:
        data["monitoring_interval"] = interval
    await db.update("registry_entries", data, "host=?", (host,))
    # monitoring_config
    existing = await db.fetchone("SELECT * FROM monitoring_config WHERE host=?", (host,))
    if existing:
        await db.update("monitoring_config", {"enabled": 1 if enabled else 0, **({"interval_seconds": interval} if interval else {})}, "host=?", (host,))
    else:
        await db.insert("monitoring_config", {
            "host": host,
            "enabled": 1 if enabled else 0,
            "interval_seconds": interval or 3600,
        })


async def remove_from_monitoring(host):
    db = await get_db()
    await db.update("registry_entries", {"monitoring_enabled": 0}, "host=?", (host,))
    await db.update("monitoring_config", {"enabled": 0}, "host=?", (host,))


async def export_registry_csv():
    db = await get_db()
    rows = await db.fetchall("SELECT * FROM registry_entries ORDER BY registry_number ASC")
    import csv, io
    if not rows:
        return ""
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return buf.getvalue()
