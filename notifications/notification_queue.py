"""Persistent notification outbox with retry and backoff."""
import json
import asyncio
import random
from datetime import datetime, timezone, timedelta
from database.db import get_db, now_iso
from config.settings import Config

MAX_RETRY_AGE_SECONDS = 3600
MAX_RETRIES = 6


def _now():
    return datetime.now(timezone.utc)


def _parse(ts):
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts)
    except Exception:
        return None


async def enqueue_notification(owner_telegram_id, event_type, payload, notification_id=None):
    db = await get_db()
    if notification_id is None:
        notification_id = f"{event_type}:{payload.get('target') if isinstance(payload, dict) else ''}:{now_iso()}"
    # dedup: skip if a pending/retrying/sending exists for same event+target
    target = payload.get("target") if isinstance(payload, dict) else None
    if target is not None:
        existing = await db.fetchone(
            "SELECT notification_id FROM notification_outbox WHERE event_type=? AND json_extract(payload,'$.target')=? AND status IN ('PENDING','SENDING','RETRYING')",
            (event_type, target),
        )
        if existing:
            return existing["notification_id"]
    try:
        await db.insert("notification_outbox", {
            "notification_id": notification_id,
            "owner_telegram_id": owner_telegram_id,
            "event_type": event_type,
            "payload": json.dumps(payload),
            "status": "PENDING",
            "attempts": 0,
            "max_attempts": 5,
            "next_attempt_at": now_iso(),
            "created_at": now_iso(),
        })
    except Exception:
        # duplicate id
        pass
    return notification_id


async def recover_pending():
    db = await get_db()
    await db.execute("UPDATE notification_outbox SET status='PENDING' WHERE status='SENDING'")
    await db.conn.commit()


async def process_outbox(bot, max_batch=20):
    if bot is None:
        return
    db = await get_db()
    now = now_iso()
    rows = await db.fetchall(
        "SELECT * FROM notification_outbox WHERE status IN ('PENDING','RETRYING') AND (next_attempt_at IS NULL OR next_attempt_at <= ?) ORDER BY id ASC LIMIT ?",
        (now, max_batch),
    )
    for row in rows:
        nid = row["notification_id"]
        # max age check
        created = _parse(row["created_at"])
        if created is not None:
            age = (datetime.now(timezone.utc) - created).total_seconds()
            if age > MAX_RETRY_AGE_SECONDS:
                await db.update("notification_outbox", {"status": "FAILED", "last_error": "max_age_exceeded"}, "notification_id=?", (nid,))
                continue
        await db.update("notification_outbox", {"status": "SENDING"}, "notification_id=?", (nid,))
        try:
            payload = json.loads(row["payload"]) if row["payload"] else {}
            text = payload.get("text") or payload.get("message") or str(payload)
            await bot.send_message(chat_id=row["owner_telegram_id"], text=text[:4000])
            await db.update("notification_outbox", {
                "status": "DELIVERED",
                "delivered_at": now_iso(),
                "attempts": row["attempts"] + 1,
            }, "notification_id=?", (nid,))
        except Exception as e:
            attempts = row["attempts"] + 1
            max_attempts = row["max_attempts"] or MAX_RETRIES
            # determine if permanent
            permanent = False
            delay = None
            try:
                from telegram.error import RetryAfter, BadRequest, Forbidden, NetworkError, TimedOut
                if isinstance(e, RetryAfter):
                    delay = getattr(e, "retry_after", None)
                    if delay is None:
                        delay = 5
                elif isinstance(e, (BadRequest, Forbidden)):
                    permanent = True
                elif isinstance(e, (NetworkError, TimedOut)):
                    permanent = False
                else:
                    permanent = False
            except Exception:
                permanent = False
            if permanent or attempts >= max_attempts:
                await db.update("notification_outbox", {
                    "status": "FAILED",
                    "attempts": attempts,
                    "last_error": str(e)[:500],
                }, "notification_id=?", (nid,))
                try:
                    await bot.send_message(chat_id=row["owner_telegram_id"], text=f"Notification delivery failed permanently: {row['event_type']}")
                except Exception:
                    pass
            else:
                if delay is None:
                    delay = min(300, (2 ** attempts) * 5)
                # jitter
                jitter = random.uniform(0, max(1, delay * 0.25))
                delay = delay + jitter
                next_at = (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat()
                await db.update("notification_outbox", {
                    "status": "RETRYING",
                    "attempts": attempts,
                    "next_attempt_at": next_at,
                    "last_error": str(e)[:500],
                }, "notification_id=?", (nid,))


async def get_outbox_stats():
    db = await get_db()
    rows = await db.fetchall("SELECT status, COUNT(*) c FROM notification_outbox GROUP BY status")
    return {r["status"]: r["c"] for r in rows}
