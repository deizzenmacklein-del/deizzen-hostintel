"""Operational records for workers, failures and bulk scan parents."""
import uuid

from database.db import get_db, now_iso


def new_id(prefix):
    return "%s-%s" % (prefix, uuid.uuid4().hex[:12])


async def heartbeat_worker(worker_id, name=None, status="ONLINE", current_task=None,
                           active_tasks=0, failure_count=None, detail=None):
    db = await get_db()
    now = now_iso()
    existing = await db.fetchone("SELECT * FROM workers WHERE worker_id=?", (worker_id,))
    if existing:
        data = {"status": status, "current_task": current_task,
                "last_heartbeat": now, "active_tasks": int(active_tasks or 0),
                "updated_at": now}
        if name is not None:
            data["name"] = name
        if failure_count is not None:
            data["failure_count"] = int(failure_count)
        if detail is not None:
            data["detail"] = str(detail)[:1000]
        await db.update("workers", data, "worker_id=?", (worker_id,))
    else:
        await db.insert("workers", {
            "worker_id": worker_id, "name": name or worker_id, "status": status,
            "current_task": current_task, "last_heartbeat": now,
            "active_tasks": int(active_tasks or 0),
            "failure_count": int(failure_count or 0),
            "detail": str(detail)[:1000] if detail else None,
            "updated_at": now,
        })
    return await db.fetchone("SELECT * FROM workers WHERE worker_id=?", (worker_id,))


async def list_workers():
    db = await get_db()
    return await db.fetchall("SELECT * FROM workers ORDER BY id ASC")


async def record_failure(category, message, reference_type=None, reference_id=None,
                         actor_telegram_id=None, diagnostic=None, failure_id=None):
    db = await get_db()
    fid = failure_id or new_id("FAIL")
    existing = await db.fetchone("SELECT * FROM operation_failures WHERE failure_id=?", (fid,))
    if existing:
        await db.update("operation_failures", {
            "diagnostic": str(diagnostic)[:2000] if diagnostic else existing.get("diagnostic"),
        }, "failure_id=?", (fid,))
        return fid
    await db.insert("operation_failures", {
        "failure_id": fid, "category": category,
        "reference_type": reference_type,
        "reference_id": str(reference_id) if reference_id is not None else None,
        "actor_telegram_id": actor_telegram_id,
        "message": str(message)[:1000],
        "diagnostic": str(diagnostic)[:2000] if diagnostic else None,
        "status": "OPEN", "created_at": now_iso(),
    })
    return fid


async def list_failures(status=None, limit=50):
    db = await get_db()
    if status:
        return await db.fetchall(
            "SELECT * FROM operation_failures WHERE status=? ORDER BY id DESC LIMIT ?",
            (status, limit),
        )
    return await db.fetchall(
        "SELECT * FROM operation_failures ORDER BY id DESC LIMIT ?", (limit,),
    )


async def create_bulk_operation(user_telegram_id, targets, scan_type="HOST_SCAN"):
    db = await get_db()
    bulk_id = new_id("BULK")
    now = now_iso()
    await db.insert("bulk_operations", {
        "bulk_id": bulk_id, "user_telegram_id": user_telegram_id,
        "scan_type": scan_type, "status": "QUEUED",
        "total": len(targets), "accepted": len(targets), "rejected": 0,
        "queued": len(targets), "running": 0, "completed": 0,
        "failed": 0, "cancelled": 0, "created_at": now,
    })
    for index, target in enumerate(targets, start=1):
        await db.insert("bulk_operation_items", {
            "bulk_id": bulk_id, "item_number": index, "scan_id": None,
            "target": str(target), "status": "QUEUED", "created_at": now,
        })
    return bulk_id


async def update_bulk_item(bulk_id, item_number, scan_id=None, status="RUNNING",
                           error=None):
    db = await get_db()
    data = {"status": status}
    if scan_id:
        data["scan_id"] = scan_id
    if error:
        data["error"] = str(error)[:1000]
    if status in ("COMPLETED", "FAILED", "CANCELLED"):
        data["finished_at"] = now_iso()
    await db.update(
        "bulk_operation_items", data, "bulk_id=? AND item_number=?",
        (bulk_id, int(item_number)),
    )
    await refresh_bulk_operation(bulk_id)


async def refresh_bulk_operation(bulk_id):
    db = await get_db()
    rows = await db.fetchall(
        "SELECT status, COUNT(*) c FROM bulk_operation_items WHERE bulk_id=? GROUP BY status",
        (bulk_id,),
    )
    counts = {str(r["status"]).upper(): int(r["c"] or 0) for r in rows}
    total = sum(counts.values())
    completed = counts.get("COMPLETED", 0)
    failed = counts.get("FAILED", 0)
    cancelled = counts.get("CANCELLED", 0)
    running = counts.get("RUNNING", 0)
    queued = counts.get("QUEUED", 0)
    if total and completed + failed + cancelled == total:
        status = "COMPLETED" if failed == 0 and cancelled == 0 else (
            "CANCELLED" if cancelled and completed + failed == 0 else "PARTIAL"
        )
        finished = now_iso()
    elif running:
        status, finished = "RUNNING", None
    else:
        status, finished = "QUEUED", None
    await db.update("bulk_operations", {
        "status": status, "total": total, "running": running, "queued": queued,
        "completed": completed, "failed": failed, "cancelled": cancelled,
        "finished_at": finished,
    }, "bulk_id=?", (bulk_id,))
    return await db.fetchone("SELECT * FROM bulk_operations WHERE bulk_id=?", (bulk_id,))


async def list_bulk_operations(limit=30):
    db = await get_db()
    return await db.fetchall(
        "SELECT * FROM bulk_operations ORDER BY id DESC LIMIT ?", (limit,)
    )


async def bulletin_items(bulk_id):
    db = await get_db()
    return await db.fetchall(
        "SELECT * FROM bulk_operation_items WHERE bulk_id=? ORDER BY item_number",
        (bulk_id,),
    )
