"""Background scheduler and durable job runner."""
import asyncio
import logging
import os
from datetime import datetime, timezone, timedelta, time as dtime
from zoneinfo import ZoneInfo
from config.settings import Config
from database.db import get_db, now_iso
from monitoring.monitoring import run_monitoring_cycle
from backup.backup_manager import create_backup
from security.lockdown import is_lockdown_active

logger = logging.getLogger(__name__)

_JOB_HANDLERS = {}


def _parse_payload(raw):
    import json
    try:
        payload = json.loads(raw or "{}")
    except Exception:
        payload = {}
    return payload if isinstance(payload, dict) else {}


async def _background_linked_scan_ids(db, include_cancelled=True):
    sql = (
        "SELECT payload FROM background_jobs WHERE status IN "
        "('PENDING','QUEUED','RUNNING','STARTED','PAUSED','RETRYING')"
    )
    if not include_cancelled:
        sql += " AND COALESCE(cancel_requested,0)=0"
    rows = await db.fetchall(sql)
    ids = set()
    for row in rows:
        payload = _parse_payload(row.get("payload"))
        scan_job_id = payload.get("scan_job_id")
        if scan_job_id:
            ids.add(str(scan_job_id))
    return ids


async def _close_linked_scan(db, payload, status, now, error):
    """Update an active linked scan without overwriting worker or result data."""
    scan_job_id = payload.get("scan_job_id") if isinstance(payload, dict) else None
    if not scan_job_id:
        return 0
    cur = await db.execute(
        "UPDATE scan_jobs SET status=?, finished_at=?, error=COALESCE(error, ?) "
        "WHERE job_id=? AND status IN ('RUNNING','STARTED','PENDING')",
        (status, now, error, str(scan_job_id)),
    )
    return cur.rowcount or 0


async def _requeue_linked_scan(db, payload):
    """Keep a queued retry's linked scan compatible with its PENDING job."""
    scan_job_id = payload.get("scan_job_id") if isinstance(payload, dict) else None
    if not scan_job_id:
        return 0
    cur = await db.execute(
        "UPDATE scan_jobs SET status='PENDING', started_at=NULL, finished_at=NULL, error=NULL "
        "WHERE job_id=? AND status IN ('RUNNING','STARTED','PENDING','INTERRUPTED') "
        "AND COALESCE(cancel_flag,0)=0",
        (str(scan_job_id),),
    )
    return cur.rowcount or 0


async def recover_interrupted_scans():
    """Close scans a restart could not finish.

    The bot executes scans inside its own process, so a RUNNING row at boot is
    stale.  Marking it INTERRUPTED keeps Scan History honest and prevents a
    cancelled or partially collected job from looking completed.  Queued or
    active non-cancelled background retry scans are protected because their
    worker still has to execute them.
    """
    db = await get_db()
    now = now_iso()
    protected = await _background_linked_scan_ids(db, include_cancelled=False)
    cancelled = await db.execute(
        "UPDATE scan_jobs SET status='CANCELLED', finished_at=?, "
        "error=COALESCE(error, 'cancelled before service restart') "
        "WHERE status IN ('RUNNING', 'PENDING', 'STARTED') "
        "AND COALESCE(cancel_flag, 0)=1",
        (now,),
    )
    if protected:
        placeholders = ",".join("?" for _ in protected)
        scans = await db.execute(
            "UPDATE scan_jobs SET status='INTERRUPTED', finished_at=?, "
            "error=COALESCE(error, 'interrupted by service restart') "
            "WHERE status IN ('RUNNING', 'PENDING', 'STARTED') "
            "AND COALESCE(cancel_flag, 0)=0 "
            "AND job_id NOT IN (%s)" % placeholders,
            (now,) + tuple(sorted(protected)),
        )
    else:
        scans = await db.execute(
            "UPDATE scan_jobs SET status='INTERRUPTED', finished_at=?, "
            "error=COALESCE(error, 'interrupted by service restart') "
            "WHERE status IN ('RUNNING', 'PENDING', 'STARTED') "
            "AND COALESCE(cancel_flag, 0)=0",
            (now,),
        )
    sessions = await db.execute(
        "UPDATE discovery_sessions SET status='INTERRUPTED', finished_at=? "
        "WHERE status IN ('RUNNING', 'PENDING', 'STARTED')",
        (now,),
    )
    try:
        from image_scanner.store import mark_interrupted as mark_images_interrupted
        images = await mark_images_interrupted()
    except Exception:
        logger.warning("Could not mark interrupted image scans", exc_info=True)
        images = 0
    return {
        "scans": scans.rowcount or 0,
        "cancelled": cancelled.rowcount or 0,
        "discoveries": sessions.rowcount or 0,
        "images": images,
    }


def register_job_handler(job_type, handler):
    _JOB_HANDLERS[job_type] = handler




async def recover_background_jobs_on_start():
    """Recover jobs left behind by a previous process without resuming cancellations.

    Cancelled RUNNING, PENDING and PAUSED jobs stay cancelled and their linked
    scans become CANCELLED (never INTERRUPTED or COMPLETED).  Active non-cancelled
    jobs are requeued with compatible linked scan state, preserving partial
    results and existing worker attribution.
    """
    db = await get_db()
    now = now_iso()
    cancelled_rows = await db.fetchall(
        "SELECT job_id, payload FROM background_jobs WHERE status IN "
        "('RUNNING','PENDING','PAUSED') AND cancel_requested=1"
    )
    cancelled = 0
    for row in cancelled_rows:
        updated = await db.update(
            "background_jobs",
            {"status": "CANCELLED", "finished_at": now,
             "error": "cancelled before service restart"},
            "job_id=? AND status IN ('RUNNING','PENDING','PAUSED')",
            (row["job_id"],),
        )
        if updated:
            cancelled += 1
        await _close_linked_scan(
            db, _parse_payload(row.get("payload")), "CANCELLED", now,
            "cancelled before service restart",
        )
    resumed_rows = await db.fetchall(
        "SELECT job_id FROM background_jobs WHERE status='RUNNING' "
        "AND COALESCE(cancel_requested,0)=0"
    )
    resumed = 0
    for row in resumed_rows:
        updated = await db.update(
            "background_jobs",
            {"status": "PENDING", "started_at": None,
             "error": "recovered after restart"},
            "job_id=? AND status='RUNNING' AND COALESCE(cancel_requested,0)=0",
            (row["job_id"],),
        )
        if updated:
            resumed += 1
    paused_rows = await db.fetchall(
        "SELECT job_id FROM background_jobs WHERE status='PAUSED' "
        "AND COALESCE(cancel_requested,0)=0 "
        "AND COALESCE((SELECT active FROM lockdown_state WHERE id=1),0)=0"
    )
    paused = 0
    for row in paused_rows:
        updated = await db.update(
            "background_jobs", {"status": "PENDING"},
            "job_id=? AND status='PAUSED' AND COALESCE(cancel_requested,0)=0",
            (row["job_id"],),
        )
        if updated:
            paused += 1
    pending_rows = await db.fetchall(
        "SELECT payload FROM background_jobs WHERE status IN ('PENDING','QUEUED') "
        "AND COALESCE(cancel_requested,0)=0"
    )
    requeued_scans = 0
    for row in pending_rows:
        requeued_scans += await _requeue_linked_scan(
            db, _parse_payload(row.get("payload"))
        )
    return {
        "cancelled": cancelled,
        "resumed": resumed,
        "paused": paused,
        "requeued_scans": requeued_scans,
    }


def _iso_age_seconds(value):
    if not value:
        return None
    try:
        text = str(value).replace("Z", "+00:00")
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - parsed).total_seconds()
    except Exception:
        return None


async def recover_stale_background_jobs(active_job_ids=(), grace_seconds=30):
    """Interrupt RUNNING background jobs that have no live task in this worker.

    Active jobs in ``active_job_ids`` are never touched, so long scans are not
    falsely detected.  Cancelled, completed and failed rows are not changed.
    Partial scan results are kept and the linked scan job is marked INTERRUPTED.
    """
    import json
    db = await get_db()
    active = set(str(job_id) for job_id in (active_job_ids or ()))
    rows = await db.fetchall(
        "SELECT * FROM background_jobs WHERE status IN ('RUNNING','STARTED')"
    )
    now = now_iso()
    recovered = []
    for row in rows:
        job_id = str(row.get("job_id"))
        if job_id in active:
            continue
        age = _iso_age_seconds(row.get("started_at") or row.get("created_at"))
        if age is not None and age < max(0, int(grace_seconds)):
            continue
        if row.get("cancel_requested"):
            await db.update("background_jobs", {
                "status": "CANCELLED", "finished_at": now,
                "error": "cancelled; worker is no longer active",
            }, "job_id=?", (job_id,))
            payload = {}
            try:
                payload = json.loads(row.get("payload") or "{}")
            except Exception:
                payload = {}
            scan_job_id = payload.get("scan_job_id") if isinstance(payload, dict) else None
            if scan_job_id:
                linked = await db.fetchone(
                    "SELECT status FROM scan_jobs WHERE job_id=?", (scan_job_id,)
                )
                if linked and str(linked.get("status") or "").upper() in (
                    "RUNNING", "STARTED", "PENDING",
                ):
                    await db.update("scan_jobs", {
                        "status": "CANCELLED", "finished_at": now,
                        "error": "cancelled; worker is no longer active; partial results kept",
                    }, "job_id=?", (scan_job_id,))
            recovered.append((job_id, "CANCELLED"))
            continue
        await db.update("background_jobs", {
            "status": "INTERRUPTED", "finished_at": now,
            "error": "worker is no longer active; marked interrupted, not completed",
        }, "job_id=?", (job_id,))
        payload = {}
        try:
            payload = json.loads(row.get("payload") or "{}")
        except Exception:
            payload = {}
        scan_job_id = payload.get("scan_job_id") if isinstance(payload, dict) else None
        if scan_job_id:
            linked = await db.fetchone(
                "SELECT status FROM scan_jobs WHERE job_id=?", (scan_job_id,)
            )
            if linked and str(linked.get("status") or "").upper() in (
                "RUNNING", "STARTED", "PENDING",
            ):
                await db.update("scan_jobs", {
                    "status": "INTERRUPTED", "finished_at": now,
                    "error": "worker became inactive; marked INTERRUPTED; partial results kept",
                }, "job_id=?", (scan_job_id,))
        recovered.append((job_id, "INTERRUPTED"))
    return recovered


async def recover_stale_foreground_scans(active_job_ids=(), grace_seconds=30):
    """Close foreground scans whose execution task is no longer alive.

    Discovery and background retry scan rows are handled by their own paths
    and are never changed here.  Live foreground tasks and queued/running
    background jobs are protected.  Cancellation stays CANCELLED, partial
    results are preserved, and a second pass is idempotent.
    """
    import json
    from workers.foreground_jobs import active_foreground_jobs

    db = await get_db()
    active = {str(job_id) for job_id in active_foreground_jobs()}
    active.update(str(job_id) for job_id in (active_job_ids or ()))
    background = await db.fetchall(
        "SELECT payload FROM background_jobs WHERE status IN "
        "('PENDING','QUEUED','RUNNING','STARTED','PAUSED','RETRYING')"
    )
    for row in background:
        try:
            payload = json.loads(row.get("payload") or "{}")
        except Exception:
            payload = {}
        if isinstance(payload, dict) and payload.get("scan_job_id"):
            active.add(str(payload["scan_job_id"]))
    rows = await db.fetchall(
        "SELECT * FROM scan_jobs WHERE status IN ('RUNNING','STARTED','PENDING') "
        "AND scan_type != 'DISCOVERY' "
        "AND (worker_id IS NULL OR worker_id='')"
    )
    now = now_iso()
    recovered = []
    for row in rows:
        job_id = str(row.get("job_id"))
        if job_id in active:
            continue
        age = _iso_age_seconds(row.get("started_at") or row.get("created_at"))
        if age is not None and age < max(0, int(grace_seconds)):
            continue
        if row.get("cancel_flag"):
            await db.update("scan_jobs", {
                "status": "CANCELLED", "finished_at": now,
                "error": "cancelled; foreground task is no longer active",
            }, "job_id=?", (job_id,))
            recovered.append((job_id, "CANCELLED"))
            continue
        await db.update("scan_jobs", {
            "status": "INTERRUPTED", "finished_at": now,
            "error": "foreground task is no longer active; marked INTERRUPTED; partial results kept",
        }, "job_id=?", (job_id,))
        recovered.append((job_id, "INTERRUPTED"))
    return recovered


class Scheduler:
    def __init__(self, bot=None):
        self.bot = bot
        self.worker_id = "WRK-%s-%s" % (os.getpid(), __import__("uuid").uuid4().hex[:6])
        self.running = False
        self.tasks = []
        self.job_semaphore = asyncio.Semaphore(Config.MAX_CONCURRENCY)
        self._stop_event = asyncio.Event()
        self._active_jobs = {}

    async def start(self):
        if self.running:
            return
        self.running = True
        db = await get_db()
        await db.execute("""
            INSERT INTO lockdown_state (id, active) VALUES (1, 0)
            ON CONFLICT(id) DO NOTHING
        """)
        await db.execute("""
            INSERT INTO recovery_state (id, recovery_code_replacement_required) VALUES (1, 0)
            ON CONFLICT(id) DO NOTHING
        """)
        # Recover interrupted jobs without resuming cancellation requests.
        await recover_background_jobs_on_start()
        await recover_interrupted_scans()
        try:
            from bot.operations import heartbeat_worker
            await heartbeat_worker(
                self.worker_id, name="scheduler", status="ONLINE", active_tasks=0,
            )
        except Exception:
            logger.debug("initial worker heartbeat skipped", exc_info=True)
        try:
            from notifications.notification_queue import recover_pending
            await recover_pending()
        except Exception:
            pass
        try:
            from reports.scheduled_execution import recover_scheduled_reports
            await recover_scheduled_reports()
        except Exception:
            logger.exception("Scheduled report recovery failed")
        try:
            from security.auth import expire_suspensions
            await expire_suspensions()
        except Exception:
            logger.exception("Suspension expiry startup check failed")
        await self._ensure_state("monitoring", enabled=True)
        await self._ensure_state("backup", enabled=True)
        await self._ensure_state("daily_summary", enabled=True)
        self.tasks = [
            asyncio.create_task(self._monitoring_loop(), name="monitoring_loop"),
            asyncio.create_task(self._backup_loop(), name="backup_loop"),
            asyncio.create_task(self._daily_summary_loop(), name="daily_summary_loop"),
            asyncio.create_task(self._job_worker_loop(), name="job_worker_loop"),
            asyncio.create_task(self._heartbeat_loop(), name="heartbeat_loop"),
            asyncio.create_task(self._notification_loop(), name="notification_loop"),
            asyncio.create_task(self._scheduled_reports_loop(), name="scheduled_reports_loop"),
        ]
        logger.info("Scheduler started")

    async def stop(self):
        self.running = False
        self._stop_event.set()
        for t in self.tasks:
            t.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        self.tasks = []
        try:
            from bot.operations import heartbeat_worker
            await heartbeat_worker(
                self.worker_id, name="scheduler", status="OFFLINE", active_tasks=0,
            )
        except Exception:
            logger.debug("offline worker heartbeat skipped", exc_info=True)
        self._active_jobs.clear()
        logger.info("Scheduler stopped")

    async def _ensure_state(self, name, enabled=True):
        db = await get_db()
        row = await db.fetchone("SELECT * FROM scheduler_state WHERE task_name=?", (name,))
        if not row:
            await db.insert("scheduler_state", {"task_name": name, "enabled": 1 if enabled else 0})

    async def enqueue_job(self, owner_telegram_id, job_type, target=None, payload=None, priority=5, max_attempts=3):
        import json
        db = await get_db()
        job_id = "BG-" + __import__("uuid").uuid4().hex[:12]
        await db.insert("background_jobs", {
            "job_id": job_id,
            "owner_telegram_id": owner_telegram_id,
            "job_type": job_type,
            "target": target,
            "payload": json.dumps(payload) if payload is not None else None,
            "status": "PENDING",
            "priority": priority,
            "attempts": 0,
            "max_attempts": max_attempts,
            "created_at": now_iso(),
        })
        return job_id

    async def cancel_job(self, job_id, actor_id):
        db = await get_db()
        row = await db.fetchone("SELECT * FROM background_jobs WHERE job_id=?", (job_id,))
        if not row:
            return False, "job not found"
        if row["owner_telegram_id"] != actor_id and not __import__("security.auth", fromlist=["is_primary_owner"]).is_primary_owner(actor_id):
            return False, "not owner"
        await db.update("background_jobs", {"cancel_requested": 1}, "job_id=?", (job_id,))
        if row["status"] in ("PENDING", "QUEUED", "RETRYING"):
            await db.update("background_jobs", {"status": "CANCELLED", "finished_at": now_iso()}, "job_id=?", (job_id,))
        return True, "cancel requested"

    async def retry_job(self, job_id, actor_id):
        from security.auth import is_primary_owner
        db = await get_db()
        row = await db.fetchone("SELECT * FROM background_jobs WHERE job_id=?", (job_id,))
        if not row:
            return False, "job not found"
        if not (row["owner_telegram_id"] == actor_id or is_primary_owner(actor_id)):
            return False, "not owner"
        if row["status"] not in ("FAILED", "CANCELLED"):
            return False, "not retryable"
        if row["attempts"] >= row["max_attempts"]:
            return False, "max attempts reached"
        await db.update("background_jobs", {"status": "PENDING", "error": None}, "job_id=?", (job_id,))
        return True, "queued for retry"

    async def _heartbeat_loop(self):
        from bot.operations import heartbeat_worker
        while self.running and not self._stop_event.is_set():
            try:
                active_ids = list(self._active_jobs.keys())
                await heartbeat_worker(
                    self.worker_id, name="scheduler", status="ONLINE",
                    current_task=",".join(active_ids)[:240] or None,
                    active_tasks=len(active_ids),
                )
                await recover_stale_background_jobs(
                    active_job_ids=active_ids, grace_seconds=30,
                )
                await recover_stale_foreground_scans(grace_seconds=30)
                await asyncio.sleep(15)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.debug("worker heartbeat loop skipped: %s", e)
                await asyncio.sleep(15)

    async def _job_worker_loop(self):
        while self.running and not self._stop_event.is_set():
            try:
                if await is_lockdown_active():
                    await asyncio.sleep(2)
                    continue
                db = await get_db()
                rows = await db.fetchall(
                    "SELECT * FROM background_jobs WHERE status='PENDING' ORDER BY priority ASC, id ASC LIMIT 10"
                )
                for row in rows:
                    if not self.running:
                        break
                    # atomic claim
                    cur = await db.conn.execute(
                        "UPDATE background_jobs SET status='RUNNING', started_at=? WHERE job_id=? AND status='PENDING'",
                        (now_iso(), row["job_id"]),
                    )
                    await db.conn.commit()
                    if cur.rowcount == 0:
                        continue
                    task = asyncio.create_task(self._run_one_job(row["job_id"]))
                    job_id = row["job_id"]
                    self._active_jobs[job_id] = task
                    task.add_done_callback(
                        lambda _task, jid=job_id: self._active_jobs.pop(jid, None)
                    )
                await asyncio.sleep(1)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.exception("job worker loop error: %s", e)
                await asyncio.sleep(2)

    async def _run_one_job(self, job_id):
        db = await get_db()
        row = await db.fetchone("SELECT * FROM background_jobs WHERE job_id=?", (job_id,))
        if not row:
            return
        async with self.job_semaphore:
            try:
                await db.update("background_jobs", {"attempts": row["attempts"] + 1}, "job_id=?", (job_id,))
                result = await self._dispatch_job(row)
                state = str(result or "").upper()
                fresh = await db.fetchone(
                    "SELECT cancel_requested, status FROM background_jobs WHERE job_id=?",
                    (job_id,),
                )
                if (fresh and fresh.get("cancel_requested")) or state == "CANCELLED":
                    await db.update(
                        "background_jobs",
                        {"status": "CANCELLED", "finished_at": now_iso(),
                         "result_summary": str(result)[:500] if result is not None else None},
                        "job_id=?", (job_id,),
                    )
                elif state in ("FAILED", "ERROR"):
                    await db.update(
                        "background_jobs",
                        {"status": "FAILED", "finished_at": now_iso(),
                         "result_summary": str(result)[:500],
                         "error": "Background job did not complete successfully."},
                        "job_id=?", (job_id,),
                    )
                else:
                    await db.update("background_jobs", {"status": "COMPLETED", "finished_at": now_iso(), "result_summary": str(result)[:500]}, "job_id=?", (job_id,))
            except Exception as e:
                logger.exception("job %s failed: %s", job_id, e)
                fresh = await db.fetchone(
                    "SELECT attempts, max_attempts, cancel_requested FROM background_jobs WHERE job_id=?",
                    (job_id,),
                )
                if fresh and fresh.get("cancel_requested"):
                    await db.update(
                        "background_jobs",
                        {"status": "CANCELLED", "finished_at": now_iso(),
                         "error": str(e)[:500] or "cancelled"},
                        "job_id=?", (job_id,),
                    )
                else:
                    retry_status = str(getattr(e, "scan_status", "") or "").upper()
                    if retry_status == "CANCELLED":
                        await db.update(
                            "background_jobs",
                            {"status": "CANCELLED", "finished_at": now_iso(),
                             "error": str(e)[:500]},
                            "job_id=?", (job_id,),
                        )
                    elif retry_status == "FAILED":
                        await db.update(
                            "background_jobs",
                            {"status": "FAILED", "finished_at": now_iso(),
                             "error": str(e)[:500]},
                            "job_id=?", (job_id,),
                        )
                    else:
                        attempts = fresh["attempts"] if fresh else 0
                        max_attempts = fresh["max_attempts"] if fresh else 3
                        if attempts < max_attempts:
                            await db.update("background_jobs", {"status": "PENDING", "error": str(e)}, "job_id=?", (job_id,))
                        else:
                            await db.update("background_jobs", {"status": "FAILED", "finished_at": now_iso(), "error": str(e)}, "job_id=?", (job_id,))

    async def _dispatch_job(self, row):
        import json
        jt = row["job_type"]
        payload = {}
        if row.get("payload"):
            try:
                payload = json.loads(row["payload"])
            except Exception:
                payload = {}
        if jt in _JOB_HANDLERS:
            handler = _JOB_HANDLERS[jt]
            return await handler(row, payload, self.bot)
        if jt == "scan_retry":
            from workers.scan_retry import execute_scan_retry
            scan_job_id = payload.get("scan_job_id")
            db = await get_db()
            if scan_job_id:
                await db.execute(
                    "UPDATE scan_jobs SET worker_id=? WHERE job_id=? AND worker_id IS NULL",
                    (self.worker_id, scan_job_id),
                )
                await db.conn.commit()
            return await execute_scan_retry(payload, self.worker_id, self.bot)
        if jt == "host_scan":
            from scanner.host_scanner.host_scanner import scan_host
            target = row.get("target")
            scan = await scan_host(target)
            return scan.get("status")
        if jt == "monitoring_cycle":
            await run_monitoring_cycle()
            return "done"
        if jt == "backup":
            ok, fname, err = await create_backup()
            if not ok:
                raise RuntimeError(err or "backup failed")
            return fname
        if jt == "daily_summary":
            await self.generate_daily_summary()
            return "sent"
        raise ValueError(f"unknown job type: {jt}")

    async def _monitoring_loop(self):
        while self.running and not self._stop_event.is_set():
            try:
                state = await get_db()
                row = await state.fetchone("SELECT * FROM scheduler_state WHERE task_name='monitoring'")
                enabled = row["enabled"] if row else 1
                if enabled and not await is_lockdown_active():
                    await run_monitoring_cycle()
                try:
                    from security.auth import expire_suspensions
                    await expire_suspensions()
                except Exception:
                    logger.exception("Suspension expiry check failed")
                await self._mark_run("monitoring")
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.exception("monitoring loop error: %s", e)
                await asyncio.sleep(60)

    async def _backup_loop(self):
        while self.running and not self._stop_event.is_set():
            try:
                db = await get_db()
                row = await db.fetchone("SELECT * FROM scheduler_state WHERE task_name='backup'")
                last = row["last_run_at"] if row else None
                now = datetime.now(timezone.utc)
                due = True
                if last:
                    try:
                        last_dt = datetime.fromisoformat(last)
                        due = (now - last_dt).total_seconds() >= Config.BACKUP_INTERVAL_HOURS * 3600
                    except Exception:
                        due = True
                if due:
                    await self._run_backup_with_notify()
                    await self._mark_run("backup")
                await asyncio.sleep(300)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.exception("backup loop error: %s", e)
                await asyncio.sleep(300)

    async def _run_backup_with_notify(self):
        ok, fname, err = await create_backup()
        if not ok:
            await self._notify_owner(f"Automatic backup failed: {err}")
            from security.audit import log_audit
            await log_audit(Config.PRIMARY_OWNER_ID, "backup_failed", "backup", fname, err, "HIGH")
        else:
            from security.audit import log_audit
            await log_audit(Config.PRIMARY_OWNER_ID, "backup_completed", "backup", fname)

    async def _daily_summary_loop(self):
        while self.running and not self._stop_event.is_set():
            try:
                tz = ZoneInfo(Config.TIMEZONE)
                now_local = datetime.now(tz)
                target_time = Config.DAILY_SUMMARY_TIME if hasattr(Config, "DAILY_SUMMARY_TIME") else "09:00"
                try:
                    hh, mm = target_time.split(":")
                    target = dtime(int(hh), int(mm))
                except Exception:
                    target = dtime(9, 0)
                db = await get_db()
                row = await db.fetchone("SELECT * FROM scheduler_state WHERE task_name='daily_summary'")
                last = row["last_run_at"] if row else None
                last_date = None
                if last:
                    try:
                        last_date = datetime.fromisoformat(last).astimezone(tz).date()
                    except Exception:
                        last_date = None
                if now_local.timetuple().tm_hour == target.hour and now_local.timetuple().tm_min == target.minute and last_date != now_local.date():
                    await self.generate_daily_summary()
                    await self._mark_run("daily_summary")
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.exception("daily summary loop error: %s", e)
                await asyncio.sleep(30)

    async def generate_daily_summary(self):
        db = await get_db()
        users = await db.fetchone("SELECT COUNT(*) c FROM users")
        approved = await db.fetchone("SELECT COUNT(*) c FROM users WHERE state='APPROVED'")
        hosts = await db.fetchone("SELECT COUNT(*) c FROM registry_entries")
        scans = await db.fetchone("SELECT COUNT(*) c FROM scan_jobs WHERE created_at >= datetime('now','-1 day')")
        outages = await db.fetchall("SELECT * FROM alerts WHERE alert_type='OUTAGE' AND created_at >= datetime('now','-1 day')")
        recoveries = await db.fetchall("SELECT * FROM alerts WHERE alert_type='RECOVERY' AND created_at >= datetime('now','-1 day')")
        discoveries = await db.fetchone("SELECT COUNT(*) c FROM discovered_hosts WHERE discovered_at >= datetime('now','-1 day')")
        tech_changes = await db.fetchall("SELECT * FROM registry_history WHERE changed_at >= datetime('now','-1 day')")
        lines = [
            "DEIZZEN HOSTINTEL DAILY SUMMARY",
            f"Generated: {now_iso()}",
            "",
            f"Total users: {users['c'] if users else 0}",
            f"Approved users: {approved['c'] if approved else 0}",
            f"Registry hosts: {hosts['c'] if hosts else 0}",
            f"Scans (24h): {scans['c'] if scans else 0}",
            f"Outages (24h): {len(outages)}",
            f"Recoveries (24h): {len(recoveries)}",
            f"Discovered hosts (24h): {discoveries['c'] if discoveries else 0}",
            f"Registry changes (24h): {len(tech_changes)}",
        ]
        text = "\n".join(lines)
        await self._notify_owner(text)
        from security.audit import log_audit
        await log_audit(Config.PRIMARY_OWNER_ID, "daily_summary_sent", "system", "summary", None)

    async def _notify_owner(self, text):
        if not self.bot:
            return
        try:
            await self.bot.send_message(chat_id=Config.PRIMARY_OWNER_ID, text=text[:4000])
        except Exception as e:
            logger.error("owner notification failed: %s", e)
            from security.audit import log_audit
            await log_audit(Config.PRIMARY_OWNER_ID, "notification_failed", "telegram", "owner", str(e), "HIGH")

    async def run_due_scheduled_reports(self, now=None):
        from reports.scheduled_execution import process_due_scheduled_reports
        return await process_due_scheduled_reports(bot=self.bot, now=now)

    async def _scheduled_reports_loop(self):
        while self.running and not self._stop_event.is_set():
            try:
                if not await is_lockdown_active():
                    await self.run_due_scheduled_reports()
                await asyncio.sleep(5)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.exception("scheduled reports loop error: %s", e)
                await asyncio.sleep(10)

    async def _notification_loop(self):
        while self.running and not self._stop_event.is_set():
            try:
                from notifications.notification_queue import process_outbox
                await process_outbox(self.bot)
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.exception("notification loop error: %s", e)
                await asyncio.sleep(10)

    async def _mark_run(self, name):
        db = await get_db()
        await db.execute(
            "INSERT INTO scheduler_state (task_name, last_run_at, enabled) VALUES (?,?,1) "
            "ON CONFLICT(task_name) DO UPDATE SET last_run_at=excluded.last_run_at",
            (name, now_iso()),
        )
        await db.conn.commit()


_scheduler_instance = None


def get_scheduler():
    global _scheduler_instance
    if _scheduler_instance is None:
        _scheduler_instance = Scheduler()
    return _scheduler_instance


async def start_scheduler(bot=None):
    global _scheduler_instance
    if _scheduler_instance is None:
        _scheduler_instance = Scheduler(bot=bot)
    else:
        _scheduler_instance.bot = bot or _scheduler_instance.bot
    await _scheduler_instance.start()
    return _scheduler_instance


async def stop_scheduler():
    global _scheduler_instance
    if _scheduler_instance is not None:
        await _scheduler_instance.stop()
