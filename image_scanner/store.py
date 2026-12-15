"""Persistence for Image Scanner sessions, targets and scan links."""
import json
import re
import uuid

from database.db import get_db, now_iso

IMAGE_REF_RE = re.compile(r"^IMG-[A-Za-z0-9]{6,20}$")
_HISTORY_PAGE = 8


def new_image_ref():
    return "IMG-" + uuid.uuid4().hex[:10]


def valid_image_ref(value):
    return bool(IMAGE_REF_RE.fullmatch(str(value or "")))


async def create_scan(tg_id, filename, mime_type, size_bytes):
    scan_id = new_image_ref()
    db = await get_db()
    await db.insert("image_scans", {
        "image_scan_id": scan_id,
        "user_telegram_id": tg_id,
        "filename": (filename or "image")[:180],
        "mime_type": (mime_type or "")[:120],
        "size_bytes": int(size_bytes or 0),
        "status": "RUNNING",
        "created_at": now_iso(),
        "cancel_flag": 0,
    })
    return scan_id


async def update_scan(scan_id, **fields):
    if not fields:
        return
    db = await get_db()
    await db.update("image_scans", fields, "image_scan_id=?", (scan_id,))


async def save_targets(scan_id, targets, metadata=None):
    db = await get_db()
    await db.execute(
        "DELETE FROM image_scan_targets WHERE image_scan_id=?", (scan_id,),
    )
    rows = []
    for number, item in enumerate(targets or [], start=1):
        rows.append((
            scan_id,
            number,
            str(item.get("original") or "")[:1000],
            str(item.get("normalized") or "")[:253],
            str(item.get("host_type") or "")[:40],
            str(item.get("root_domain") or "")[:253],
            str(item.get("path") or "")[:1000],
            float(item.get("confidence") or 0.0),
            str(item.get("validation") or "")[:120],
            str(item.get("classification") or "")[:80],
            1 if item.get("selected", True) else 0,
            json.dumps((item.get("occurrences") or [])[:12]),
            now_iso(),
        ))
    if rows:
        await db.conn.executemany(
            "INSERT INTO image_scan_targets "
            "(image_scan_id, target_number, original, normalized, host_type, "
            "root_domain, path, confidence, validation, classification, selected, "
            "occurrences, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )
    counts = metadata or {}
    await db.update(
        "image_scans",
        {
            "target_count": counts.get("targets", len(rows)),
            "valid_count": counts.get("valid", len(rows)),
            "root_domain_count": counts.get("roots", 0),
            "ip_count": counts.get("ips", 0),
        },
        "image_scan_id=?", (scan_id,),
    )
    await db.conn.commit()


async def load_scan(scan_id, tg_id=None):
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM image_scans WHERE image_scan_id=?", (scan_id,),
    )
    if not row:
        return None
    if tg_id is not None and int(row.get("user_telegram_id") or 0) != int(tg_id):
        return None
    targets = await db.fetchall(
        "SELECT * FROM image_scan_targets WHERE image_scan_id=? "
        "ORDER BY target_number",
        (scan_id,),
    )
    links = await db.fetchall(
        "SELECT * FROM image_scan_links WHERE image_scan_id=? ORDER BY id",
        (scan_id,),
    )
    for item in targets:
        try:
            item["occurrences"] = json.loads(item.get("occurrences") or "[]")
        except (TypeError, ValueError):
            item["occurrences"] = []
        item["selected"] = bool(item.get("selected"))
    row["targets"] = targets
    row["links"] = links
    return row


async def latest_scan(tg_id):
    db = await get_db()
    row = await db.fetchone(
        "SELECT image_scan_id FROM image_scans WHERE user_telegram_id=? "
        "AND status NOT IN ('RUNNING') ORDER BY id DESC LIMIT 1",
        (tg_id,),
    )
    return await load_scan(row["image_scan_id"], tg_id) if row else None


async def active_scan(tg_id):
    db = await get_db()
    row = await db.fetchone(
        "SELECT image_scan_id FROM image_scans WHERE user_telegram_id=? "
        "AND status IN ('RUNNING', 'PROCESSING') ORDER BY id DESC LIMIT 1",
        (tg_id,),
    )
    return await load_scan(row["image_scan_id"], tg_id) if row else None


async def history(tg_id, page=1, per_page=_HISTORY_PAGE):
    db = await get_db()
    total_row = await db.fetchone(
        "SELECT COUNT(*) AS total FROM image_scans WHERE user_telegram_id=?",
        (tg_id,),
    )
    total = int((total_row or {}).get("total") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(max(1, int(page or 1)), pages)
    rows = await db.fetchall(
        "SELECT * FROM image_scans WHERE user_telegram_id=? "
        "ORDER BY id DESC LIMIT ? OFFSET ?",
        (tg_id, per_page, (page - 1) * per_page),
    )
    for row in rows:
        root_rows = await db.fetchall(
            "SELECT root_domain, MIN(target_number) AS first_seen "
            "FROM image_scan_targets WHERE image_scan_id=? "
            "AND root_domain IS NOT NULL AND root_domain != '' "
            "AND classification NOT LIKE '%LOCAL%' "
            "GROUP BY root_domain ORDER BY first_seen",
            (row.get("image_scan_id"),),
        )
        row["root_domains"] = [r.get("root_domain") for r in root_rows]
        links = await db.fetchall(
            "SELECT kind, status, COUNT(*) AS total FROM image_scan_links "
            "WHERE image_scan_id=? GROUP BY kind, status",
            (row.get("image_scan_id"),),
        )
        counts = {}
        for link in links:
            counts[link.get("status")] = counts.get(link.get("status"), 0) + int(link.get("total") or 0)
        row["link_status_counts"] = counts
    return rows, page, pages, total


async def toggle_target(scan_id, number):
    db = await get_db()
    row = await db.fetchone(
        "SELECT selected FROM image_scan_targets "
        "WHERE image_scan_id=? AND target_number=?",
        (scan_id, int(number)),
    )
    if not row:
        return None
    new_value = 0 if row.get("selected") else 1
    await db.update(
        "image_scan_targets", {"selected": new_value},
        "image_scan_id=? AND target_number=?", (scan_id, int(number)),
    )
    return bool(new_value)


async def select_all(scan_id, selected=True):
    db = await get_db()
    await db.update(
        "image_scan_targets", {"selected": 1 if selected else 0},
        "image_scan_id=?", (scan_id,),
    )


async def link_reference(scan_id, kind, reference, target, status="RUNNING"):
    db = await get_db()
    await db.execute(
        "INSERT INTO image_scan_links "
        "(image_scan_id, kind, reference, target, status, created_at) "
        "VALUES (?,?,?,?,?,?) "
        "ON CONFLICT(image_scan_id, kind, reference) DO UPDATE SET "
        "status=excluded.status, target=excluded.target",
        (scan_id, kind, reference, target, status, now_iso()),
    )


async def update_link(scan_id, kind, reference, status):
    db = await get_db()
    await db.update(
        "image_scan_links", {"status": status},
        "image_scan_id=? AND kind=? AND reference=?",
        (scan_id, kind, reference),
    )


async def status_of(scan_id):
    """A lightweight (status, cancel_flag) read for progress loops."""
    db = await get_db()
    row = await db.fetchone(
        "SELECT status, cancel_flag FROM image_scans WHERE image_scan_id=?",
        (scan_id,),
    )
    if not row:
        return None, 0
    return row.get("status"), int(row.get("cancel_flag") or 0)


async def mark_cancelled(scan_id):
    await update_scan(
        scan_id, status="CANCELLED", finished_at=now_iso(), cancel_flag=1,
        selected_method="CANCELLED",
    )


async def get_settings(tg_id):
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM image_user_settings WHERE user_telegram_id=?", (tg_id,),
    )
    if row:
        return {"top_region": bool(row.get("top_region", 1))}
    return {"top_region": True}


async def set_top_region(tg_id, enabled):
    db = await get_db()
    await db.execute(
        "INSERT INTO image_user_settings "
        "(user_telegram_id, top_region, updated_at) VALUES (?,?,?) "
        "ON CONFLICT(user_telegram_id) DO UPDATE SET "
        "top_region=excluded.top_region, updated_at=excluded.updated_at",
        (tg_id, 1 if enabled else 0, now_iso()),
    )
    return {"top_region": bool(enabled)}


async def mark_interrupted():
    """A restart cannot finish an in-process OCR job."""
    db = await get_db()
    cur = await db.execute(
        "UPDATE image_scans SET status='INTERRUPTED', finished_at=?, "
        "error=COALESCE(error, 'interrupted by service restart') "
        "WHERE status IN ('RUNNING', 'PROCESSING')",
        (now_iso(),),
    )
    await db.execute(
        "UPDATE image_scan_links SET status='INTERRUPTED' WHERE status='RUNNING'"
    )
    return cur.rowcount or 0
