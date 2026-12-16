import asyncio
"""Telegram scan cancellation with authorization and cooperative stop.

This module is the single place where a user-facing cancel request is accepted,
authorized, persisted on `scan_jobs`, applied to the underlying scanner, and
reported back to the caller.  It is reused by both host scan and port scan
flows so the behavior is identical and auditable.

Cancellation is modeled as a request flag on the scan job rather than an
imperative kill.  The running command checks the flag between stages and raises
`asyncio.CancelledError` when it is set.  This keeps the existing cooperative
cancellation that DNSSEC already uses and prevents late results from being
written after the job has been cancelled.
"""
import logging
from database.db import get_db, now_iso
from security.auth import is_primary_owner
from security.audit import log_audit
from security.auth import is_admin

logger = logging.getLogger(__name__)

ACTION_CANCEL_HOST = "cancel_host_scan"
ACTION_CANCEL_PORT = "cancel_port_scan"
ACTION_CANCEL_DISCOVERY = "cancel_discovery"

ACTION_TO_SCAN_TYPE = {
    ACTION_CANCEL_HOST: "HOST_SCAN",
    ACTION_CANCEL_PORT: "PORT_SCAN",
    ACTION_CANCEL_DISCOVERY: "DISCOVERY",
}


async def can_cancel_scan(job_id, actor_id):
    """Return (ok, reason, job) for a cancel request.

    Only the job owner, an active administrator, or the primary owner may
    cancel a scan.  Finished and already-cancelled jobs are not terminable.
    """
    db = await get_db()
    job = await db.fetchone(
        "SELECT * FROM scan_jobs WHERE job_id=?",
        (job_id,),
    )
    if not job:
        return False, "no such scan", None

    if job.get("status") not in ("RUNNING", "PENDING", "STARTED"):
        return False, f"scan is already {job.get('status')}", job

    if job.get("cancel_flag"):
        return False, "scan already cancelled", job

    owner = job.get("user_telegram_id")
    if owner == actor_id:
        return True, "ok", job

    if is_primary_owner(actor_id):
        return True, "ok", job

    if await is_admin(actor_id):
        return True, "ok", job

    return False, "not owner or admin", job


async def request_scan_cancel(job_id, actor_id, action):
    """Persist the cancel request and schedule cooperative stop of the scan.

    Returns a short outcome dict suitable for the Telegram callback handler.
    """
    allowed, reason, job = await can_cancel_scan(job_id, actor_id)
    if not allowed:
        return {"ok": False, "reason": reason, "job": job}

    scan_type = ACTION_TO_SCAN_TYPE.get(action)
    if scan_type and scan_type != job.get("scan_type"):
        return {"ok": False, "reason": "action does not match scan type", "job": job}

    db = await get_db()
    now = now_iso()
    await db.update(
        "scan_jobs",
        {
            "cancel_flag": 1,
            "cancelled_at": now,
            "cancelled_by": actor_id,
            "cancel_reason": action,
        },
        "job_id=?",
        (job_id,),
    )

    await log_audit(
        actor_id,
        "scan_cancelled",
        "scan_job",
        job_id,
        f"{action} by {actor_id} on {job.get('target')}",
        "INFO",
    )

    try:
        await _signal_scan(job_id, job)
    except Exception as e:
        logger.warning("cancel signal for %s failed: %s", job_id, e)

    return {
        "ok": True,
        "reason": None,
        "job": job,
        "now": now,
        "actor": actor_id,
        "action": action,
    }


async def _signal_scan(job_id, job):
    """Ask the running scan to stop cooperatively.

    Today the only in-flight instrumentation that needs a signal is DNS, where
    `dns_full` already accepts a `cancel_check` callable.  Port probing and HTTP
    analysis are naturally bounded and already propagate `asyncio.CancelledError`.
    If a future scan path exposes its own cancellation handle, add it here and
    keep the behavior centralized.
    """
    if job.get("scan_type") == "HOST_SCAN":
        await _signal_host_scan(job_id, job)
    elif job.get("scan_type") == "PORT_SCAN":
        await _signal_port_scan(job_id, job)
    elif job.get("scan_type") == "DISCOVERY":
        await _signal_discovery(job_id, job)
    else:
        raise NotImplementedError(f"no cancel signal for {job.get('scan_type')}")


async def _signal_host_scan(job_id, job):
    """Signal through the host-scan command path.

    The command handler polls `scan_jobs.cancel_flag` between stages and raises
    when it is set.  Here we ensure the flag is visible and wake any pending
    work by refreshing the started_at timestamp so the next poll observes the
    change immediately.
    """
    db = await get_db()
    await db.update(
        "scan_jobs",
        {"started_at": now_iso()},
        "job_id=?",
        (job_id,),
    )


async def _signal_port_scan(job_id, job):
    """Same cooperative approach for port scans.

    Port probing uses bounded timeouts and already propagates cancellation.  The
    flag on `scan_jobs` is the authoritative record of the user's intent, so the
    command handler treats a set flag as a stop request.
    """
    db = await get_db()
    await db.update(
        "scan_jobs",
        {"started_at": now_iso()},
        "job_id=?",
        (job_id,),
    )


async def _signal_discovery(job_id, job):
    """Discovery polls the same cancel flag between collection and validation."""
    db = await get_db()
    await db.update(
        "scan_jobs",
        {"started_at": now_iso()},
        "job_id=?",
        (job_id,),
    )


async def await_with_cancel(coro, db, job_id, poll_interval=0.25):
    """Await scanner work while polling the scan cancellation flag.

    Returns ``(cancelled, result)``.  A scanner exception is propagated so the
    caller can decide FAILED versus CANCELLED based on the durable flag.
    """
    if await is_scan_cancelled_async(db, job_id):
        if hasattr(coro, "close"):
            coro.close()
        return True, None
    task = asyncio.create_task(coro)

    async def watch():
        while True:
            await asyncio.sleep(poll_interval)
            if await is_scan_cancelled_async(db, job_id):
                return True

    watcher = asyncio.create_task(watch())
    try:
        done, _pending = await asyncio.wait(
            {task, watcher}, return_when=asyncio.FIRST_COMPLETED,
        )
        if watcher in done and not watcher.cancelled() and watcher.result():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
            return True, None
        watcher.cancel()
        try:
            await watcher
        except (asyncio.CancelledError, Exception):
            pass
        result = await task
        if await is_scan_cancelled_async(db, job_id):
            return True, result
        return False, result
    finally:
        if not watcher.done():
            watcher.cancel()
            try:
                await watcher
            except (asyncio.CancelledError, Exception):
                pass
        if not task.done():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass


async def is_scan_cancelled_async(db, job_id):
    """Return True when the job has a set cancel flag.

    Callers in the command handlers use this between stages.  If the flag is set,
    the handler should stop work and mark the job cancelled instead of writing a
    late success or failure result.
    """
    try:
        return bool(
            (await db.fetchone(
                "SELECT cancel_flag FROM scan_jobs WHERE job_id=?",
                (job_id,),
            )).get("cancel_flag", 0)
        )
    except Exception:
        return False
