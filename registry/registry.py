"""Automatic host intelligence registry.

The registry stores evidence.  It is never a gate for a scan: a new host is
accepted from any qualifying live observation, and an existing host is updated
without losing its first-seen time or its change history.
"""
import ipaddress
import uuid
from database.db import get_db, now_iso
from intelligence.realtime import qualifies_for_registry, registry_payload


def source_type_for(host, origin=None):
    """Classify one source target from its actual syntax."""
    value = str(host or "").strip().strip("[]").rstrip(".")
    try:
        ip = ipaddress.ip_address(value)
        return "IPV4" if ip.version == 4 else "IPV6"
    except ValueError:
        pass
    lowered = value.lower()
    if lowered.startswith(("http://", "https://")):
        return "URL"
    labels = [p for p in lowered.split(".") if p]
    if len(labels) >= 3:
        return "SUBDOMAIN"
    return "DOMAIN"


def normalize_source_target(host):
    text = str(host or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        try:
            from urllib.parse import urlsplit
            parsed = urlsplit(text if "://" in text else "//" + text)
            text = parsed.hostname or text.split("://", 1)[1].split("/", 1)[0]
        except Exception:
            text = text.split("://", 1)[1].split("/", 1)[0]
    else:
        text = text.split("/", 1)[0]
    text = text.strip().strip("[]").rstrip(".")
    if text.count(":") == 1:
        # host:port (IPv6 addresses keep their multiple colons)
        text = text.split(":", 1)[0].rstrip(".")
    return text


def verification_for(data):
    """Evidence-based source verification status."""
    explicit = str(data.get("verification_status") or "").upper()
    if explicit in ("VERIFIED", "UNVERIFIED", "REJECTED"):
        return explicit
    status = str(data.get("status") or "").upper()
    if status in ("REJECTED", "INVALID"):
        return "REJECTED"
    try:
        code = int(data.get("http_status"))
    except (TypeError, ValueError):
        code = 0
    if 100 <= code < 500:
        return "VERIFIED"
    return "UNVERIFIED"


async def next_registry_number():
    db = await get_db()
    row = await db.fetchone("SELECT MAX(registry_number) as m FROM registry_entries")
    m = row["m"] if row and row["m"] is not None else 0
    return m + 1


async def record_history(registry_number, change_type, field_name=None, old_value=None,
                         new_value=None):
    db = await get_db()
    await db.insert("registry_history", {
        "registry_number": registry_number,
        "change_type": change_type,
        "field_name": field_name,
        "old_value": None if old_value is None else str(old_value),
        "new_value": None if new_value is None else str(new_value),
        "changed_at": now_iso(),
    })


async def _record_if_changed(registry_number, change_type, field_name, new_value):
    """Record a history note only when the latest note has a different value."""
    if new_value is None:
        return
    db = await get_db()
    row = await db.fetchone(
        "SELECT new_value FROM registry_history WHERE registry_number=? AND "
        "change_type=? AND field_name=? ORDER BY id DESC LIMIT 1",
        (registry_number, change_type, field_name),
    )
    if row and row.get("new_value") == str(new_value):
        return
    await record_history(
        registry_number, change_type, field_name,
        row.get("new_value") if row else None, new_value,
    )


def _submission_label(data):
    """Who submitted a host, kept readable in the registry history."""
    submitted_by = data.get("submitted_by")
    username = data.get("submitted_username")
    if submitted_by in (None, ""):
        return None
    label = str(submitted_by)
    if username:
        label += " (@%s)" % str(username).lstrip("@")
    return label


async def add_or_update_host(host, data):
    """Create or update one unique normalised host record.

    Every changed field keeps its old and new value in ``registry_history``.
    ``first_discovered`` and the first submitter are never overwritten.  The
    first known submitter is filled in on an older record that has none.
    """
    host = normalize_source_target(host)
    data = dict(data or {})
    db = await get_db()
    existing = await db.fetchone(
        "SELECT * FROM registry_entries WHERE lower(host)=lower(?) ORDER BY id LIMIT 1",
        (host,),
    )
    if existing:
        update_data = {}
        changes = []
        for field in (
            "resolved_ip", "http_status", "https_status", "server_tech", "os_indicator",
            "cdn_proxy", "working_subdomains", "status", "confidence",
            "classification", "subdomain_count", "last_scan_id", "last_scan_type",
            "last_scan_at",
        ):
            if field not in data:
                continue
            new_value = data.get(field)
            if new_value is None or new_value == "":
                continue
            old_value = existing.get(field)
            if str(old_value) == str(new_value):
                continue
            update_data[field] = new_value
            changes.append((field, old_value, new_value))
        # Attribution belongs to the first submitter, never the latest scan.
        for field in ("submitted_by", "submitted_username", "submission_source"):
            new_value = data.get(field)
            if new_value in (None, "") or existing.get(field) not in (None, ""):
                continue
            update_data[field] = new_value
            changes.append((field, existing.get(field), new_value))
        if existing.get("submitted_at") in (None, "") and data.get("submitted_by") not in (None, ""):
            update_data["submitted_at"] = data.get("submitted_at") or now_iso()
            changes.append(("submitted_at", existing.get("submitted_at"), update_data["submitted_at"]))
        update_data["last_verified"] = now_iso()
        update_data["updated_at"] = now_iso()
        update_data.setdefault("target_type", source_type_for(host, data.get("origin")))
        update_data.setdefault("verification_status", verification_for({**existing, **data}))
        if data.get("origin") and not existing.get("origin"):
            update_data["origin"] = data.get("origin")
        await db.update("registry_entries", update_data, "host=?", (host,))
        for field, old_value, new_value in changes:
            await record_history(
                existing["registry_number"], "UPDATED", field, old_value, new_value
            )
        await record_history(
            existing["registry_number"], "REVERIFIED", "last_verified",
            existing.get("last_verified"), update_data["last_verified"],
        )
        label = _submission_label(data)
        if label:
            await _record_if_changed(
                existing["registry_number"], "SUBMITTED", "submitted_by", label,
            )
        return existing["registry_number"], False

    num = await next_registry_number()
    submitted_at = now_iso()
    try:
        await db.insert("registry_entries", {
            "registry_number": num,
            "source_ref": "SRC-%06d" % num,
            "host": host,
            "target_type": source_type_for(host, data.get("origin")),
            "origin": data.get("origin") or data.get("submission_source") or "SCAN",
            "verification_status": verification_for(data),
            "updated_at": submitted_at,
            "resolved_ip": data.get("resolved_ip"),
            "http_status": data.get("http_status"),
            "server_tech": data.get("server_tech"),
            "os_indicator": data.get("os_indicator"),
            "cdn_proxy": data.get("cdn_proxy"),
            "working_subdomains": data.get("working_subdomains"),
            "discovery_source": data.get("discovery_source"),
            "submitted_by": data.get("submitted_by"),
            "submitted_username": data.get("submitted_username"),
            "submission_source": data.get("submission_source") or data.get("discovery_source"),
            "submitted_at": submitted_at if data.get("submitted_by") not in (None, "") else None,
            "first_discovered": submitted_at,
            "last_verified": submitted_at,
            "monitoring_enabled": 0,
            "status": data.get("status") or "ACTIVE",
            "confidence": data.get("confidence", "UNKNOWN"),
            "classification": data.get("classification"),
            "https_status": data.get("https_status"),
            "subdomain_count": data.get("subdomain_count", 0),
            "last_scan_id": data.get("last_scan_id"),
            "last_scan_type": data.get("last_scan_type"),
            "last_scan_at": data.get("last_scan_at"),
        })
    except Exception:
        # A concurrent scan may have inserted the same unique host first.
        existing = await db.fetchone("SELECT * FROM registry_entries WHERE host=?", (host,))
        if not existing:
            raise
        return existing["registry_number"], False
    await record_history(num, "CREATED", "host", None, host)
    for field in ("resolved_ip", "http_status", "server_tech", "cdn_proxy"):
        if data.get(field) not in (None, ""):
            await record_history(num, "CREATED", field, None, data.get(field))
    label = _submission_label(data)
    if label:
        await record_history(num, "SUBMITTED", "submitted_by", None, label)
        if data.get("submission_source"):
            await record_history(
                num, "SUBMITTED", "submission_source", None,
                data.get("submission_source"),
            )
    return num, True


async def update_from_scan(scan, source="live_scan", submitted_by=None,
                           submitted_username=None, job_id=None):
    """Register a qualifying live scan, or update the existing unique record.

    Returns ``(registry_number, is_new, reason)``.  A failed or blocked target
    returns ``(None, False, reason)`` and is not registered.
    """
    ok, reason = qualifies_for_registry(scan)
    if not ok:
        return None, False, reason
    host = scan.get("host")
    payload = registry_payload(scan, source=source)
    scan_ref = job_id or scan.get("job_id") or scan.get("scan_id")
    http = scan.get("http") if isinstance(scan.get("http"), dict) else {}
    payload.update({
        "submitted_by": submitted_by,
        "submitted_username": submitted_username,
        "submission_source": source,
        "classification": scan.get("classification") or scan.get("final_classification"),
        "https_status": http.get("https_status"),
        "subdomain_count": len(scan.get("subdomains") or scan.get("related_hosts") or []),
        "last_scan_id": scan_ref,
        "last_scan_type": str(scan.get("scan_type") or "HOST_SCAN").upper(),
        "last_scan_at": now_iso(),
    })
    number, is_new = await add_or_update_host(host, payload)
    if scan_ref:
        db = await get_db()
        try:
            await db.insert("registry_scan_links", {
                "registry_number": number,
                "scan_job_id": str(scan_ref),
                "scan_type": payload.get("last_scan_type"),
                "target": normalize_source_target(host),
                "created_at": now_iso(),
            })
        except Exception:
            # The unique (registry_number, scan_job_id) key prevents duplicates.
            pass
    dnssec = (scan.get("dnssec") or (scan.get("dns") or {}).get("dnssec") or {})
    await _record_if_changed(number, "DNSSEC", "status", dnssec.get("status"))
    ports = scan.get("ports") if isinstance(scan.get("ports"), list) else None
    if ports is not None:
        open_ports = sorted(p.get("port") for p in ports if p.get("status") == "OPEN")
        await _record_if_changed(number, "PORT_SCAN", "open_ports", f"open={open_ports}")
    dns_state = (scan.get("dns_state") or {}).get("state")
    await _record_if_changed(number, "DNS_STATE", "state", dns_state)
    return number, is_new, reason


async def audit_registry_consistency():
    """Audit duplicate hosts, missing indexes and unlinked registry entries.

    Read-only.  ``Database.init_schema`` merges duplicate case variants
    safely (history and scan links are kept); this audit verifies none remain.
    """
    db = await get_db()
    duplicates = await db.fetchall(
        "SELECT lower(trim(host)) AS host, COUNT(*) AS copies, "
        "GROUP_CONCAT(registry_number) AS numbers FROM registry_entries "
        "GROUP BY lower(trim(host)) HAVING COUNT(*) > 1"
    )
    indexes = {row["name"] for row in await db.fetchall(
        "SELECT name FROM sqlite_master WHERE type='index'"
    )}
    expected_indexes = (
        "idx_registry_host", "idx_registry_status", "idx_registry_updated",
        "idx_registry_ip", "idx_registry_scan_links_registry",
        "idx_registry_scan_links_job", "idx_scan_jobs_user_created",
        "idx_scan_jobs_target",
    )
    unlinked = await db.fetchone(
        "SELECT COUNT(*) AS c FROM registry_entries r "
        "WHERE NOT EXISTS (SELECT 1 FROM registry_scan_links l "
        "WHERE l.registry_number=r.registry_number)"
    )
    return {
        "duplicates": duplicates or [],
        "missing_indexes": [name for name in expected_indexes if name not in indexes],
        "unlinked_entries": unlinked["c"] if unlinked else 0,
        "ok": not duplicates and all(name in indexes for name in expected_indexes),
    }


async def get_registry_page(page=1, per_page=10, filter_status=None,
                            query=None, sort="number", classification=None):
    db = await get_db()
    offset = (max(1, int(page or 1)) - 1) * per_page
    where = []
    params = []
    if filter_status:
        where.append("status=?")
        params.append(filter_status)
    if classification:
        where.append("classification=?")
        params.append(classification)
    if query:
        where.append("(lower(host) LIKE ? OR lower(coalesce(resolved_ip,'')) LIKE ?)")
        like = "%" + str(query).strip().lower() + "%"
        params.extend([like, like])
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    order = {
        "host": "lower(host) ASC",
        "status": "status ASC, registry_number ASC",
        "classification": "coalesce(classification,'') ASC, registry_number ASC",
        "last_scan": "coalesce(last_scan_at, last_verified, first_discovered) DESC",
        "number": "registry_number ASC",
    }.get(str(sort or "number").lower(), "registry_number ASC")
    rows = await db.fetchall(
        "SELECT * FROM registry_entries" + clause + " ORDER BY " + order + " LIMIT ? OFFSET ?",
        tuple(params) + (per_page, offset),
    )
    total_row = await db.fetchone(
        "SELECT COUNT(*) as c FROM registry_entries" + clause, tuple(params),
    )
    total = total_row["c"] if total_row else 0
    return rows, total


async def search_registry(query):
    db = await get_db()
    q = (
        "SELECT * FROM registry_entries WHERE host LIKE ? OR resolved_ip LIKE ? "
        "ORDER BY registry_number ASC"
    )
    like = f"%{query}%"
    return await db.fetchall(q, (like, like))


async def get_registry_entry(registry_number=None, host=None):
    db = await get_db()
    if registry_number is not None:
        return await db.fetchone(
            "SELECT * FROM registry_entries WHERE registry_number=?", (registry_number,)
        )
    if host:
        return await db.fetchone("SELECT * FROM registry_entries WHERE host=?", (host,))
    return None


async def get_registry_history(host, limit=20):
    """Change history for a host, newest first."""
    db = await get_db()
    entry = await db.fetchone(
        "SELECT registry_number FROM registry_entries WHERE host=?", (host,)
    )
    if not entry:
        return []
    return await db.fetchall(
        "SELECT change_type, field_name, old_value, new_value, changed_at "
        "FROM registry_history WHERE registry_number=? ORDER BY id DESC LIMIT ?",
        (entry["registry_number"], limit),
    )


async def toggle_monitoring(host, enabled, interval=None):
    db = await get_db()
    data = {"monitoring_enabled": 1 if enabled else 0}
    if interval is not None:
        data["monitoring_interval"] = interval
    await db.update("registry_entries", data, "host=?", (host,))
    existing = await db.fetchone("SELECT * FROM monitoring_config WHERE host=?", (host,))
    if existing:
        await db.update(
            "monitoring_config",
            {"enabled": 1 if enabled else 0, **({"interval_seconds": interval} if interval else {})},
            "host=?",
            (host,),
        )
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
    import csv
    import io
    if not rows:
        return ""
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return buf.getvalue()
